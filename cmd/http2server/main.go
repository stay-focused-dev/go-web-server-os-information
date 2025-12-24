package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func usage() {
	fmt.Printf("Usage: %s -port HTTP_PORT -key-path X509_KEY_PATH -crt-path X509_CRT_PATH\n", filepath.Base(os.Args[0]))
	os.Exit(1)
}

func main() {
	port := flag.Int("port", 8443, "HTTP port")
	serverKeyPath := flag.String("key-path", "", "X509 key path")
	serverCrtPath := flag.String("crt-path", "", "X509 crt path")
	flag.Parse()

	if *serverKeyPath == "" || *serverCrtPath == "" {
		usage()
	}

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", *port))
	if err != nil {
		panic(err)
	}
	defer listener.Close()

	for {
		conn, err := listener.Accept()
		if err != nil {
			continue
		}

		go handleConnection(conn, *serverKeyPath, *serverCrtPath)
	}
}

func htmlResp(resp MyResponse) []byte {
	var respBuilder strings.Builder
	fmt.Fprintf(&respBuilder, "<html><body>\n")
	fmt.Fprintf(&respBuilder, "<div>hostname: %s</div>\n", resp.Hostname)
	fmt.Fprintf(&respBuilder, "<div>remoteAddr: %s</div>\n", resp.RemoteAddr)

	fmt.Fprintf(&respBuilder, "<div>headers:</div>\n")
	headerNames := make([]string, len(resp.Headers))
	i := 0
	for name := range resp.Headers {
		headerNames[i] = name
		i += 1
	}
	sort.Strings(headerNames)
	for _, name := range headerNames {
		fmt.Fprintf(&respBuilder, "<div>&nbsp;&nbsp;%s: %s<div>\n", name, resp.Headers[name])
	}

	fmt.Fprintf(&respBuilder, "<div>url: %s</div>\n", resp.Url)
	fmt.Fprintf(&respBuilder, "<div>method: %s</div>\n", resp.Method)

	respBuilder.WriteString("</body></html>")
	return []byte(respBuilder.String())
}

func jsonResp(resp MyResponse) []byte {
	data, err := json.Marshal(resp)
	if err != nil {
		return fmt.Appendf(nil, `{"error": "failed to marshal response: %v"}`, err)
	}
	return data
}

func handleReq(stream *Stream, state *ConnectionState) (responseBody []byte, contentType string) {
	resp := myResponse(state.remoteAddr, stream)

	switch stream.path {
	case "/api":
		responseBody = jsonResp(resp)
		contentType = "application/json"
	default:
		responseBody = htmlResp(resp)
		contentType = "text/html"
	}

	waitStr := stream.query.Get("wait")
	wait, err := strconv.Atoi(waitStr)
	if err != nil {
		wait = 0
	}

	if wait > 0 {
		time.Sleep(time.Duration(wait) * time.Millisecond)
	}
	return
}

func handleConnection(conn net.Conn, serverKeyPath string, serverCrtPath string) {
	defer conn.Close()

	remoteAddr := conn.RemoteAddr()
	fmt.Printf("New connection from %s\n", remoteAddr)

	tlsConn := performTLSHandshake(conn, serverKeyPath, serverCrtPath)
	if tlsConn == nil {
		fmt.Println("TLS handshake failed")
		return
	}
	fmt.Println("TLS handshake completed")

	if !readConnectionPreface(tlsConn) {
		fmt.Println("Connection preface failed")
		return
	}
	fmt.Println("Connection preface received")

	framer := http2.NewFramer(tlsConn, tlsConn)
	state := &ConnectionState{
		framer:       framer,
		streams:      make(map[uint32]*Stream),
		hpackDecoder: hpack.NewDecoder(4096, nil),
		remoteAddr:   remoteAddr,
	}

	if !exchangeSettings(framer, state) {
		fmt.Println("Settings exchange failed")
		return
	}
	fmt.Println("Settings exchange completed")

	fmt.Println("Starting frame loop")
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			fmt.Printf("Frame read error: %v\n", err)
			return
		}

		fmt.Printf("Received frame: type=%v, stream=%d\n", frame.Header().Type, frame.Header().StreamID)

		if err := processFrame(frame, state); err != nil {
			fmt.Printf("Frame processing error: %v\n", err)
			return
		}
	}
}

func performTLSHandshake(conn net.Conn, serverKeyPath string, serverCrtPath string) *tls.Conn {
	cert, err := tls.LoadX509KeyPair(serverCrtPath, serverKeyPath)
	if err != nil {
		fmt.Printf("Failed to load certifcates: %v\n", err)
		return nil
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}

	tlsConn := tls.Server(conn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		return nil
	}

	if tlsConn.ConnectionState().NegotiatedProtocol != "h2" {
		return nil
	}

	return tlsConn
}

var clientPreface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

func readConnectionPreface(conn net.Conn) bool {
	buf := make([]byte, len(clientPreface))

	if _, err := io.ReadFull(conn, buf); err != nil {
		return false
	}

	if !bytes.Equal(buf, clientPreface) {
		return false
	}

	return true
}

func exchangeSettings(framer *http2.Framer, state *ConnectionState) bool {
	settings := []http2.Setting{
		{ID: http2.SettingMaxConcurrentStreams, Val: 100},
		{ID: http2.SettingMaxFrameSize, Val: 16384},
		{ID: http2.SettingInitialWindowSize, Val: 65535},
	}

	fmt.Println("\tSending SETTINGS frame")
	if err := framer.WriteSettings(settings...); err != nil {
		fmt.Printf("Write settings error: %v\n", err)
		return false
	}

	fmt.Println("\tWaiting for client SETTINGS")
	frame, err := framer.ReadFrame()
	if err != nil {
		fmt.Printf("\tRead settings error: %v\n", err)
		return false
	}

	settingsFrame, ok := frame.(*http2.SettingsFrame)
	if !ok {
		fmt.Printf("\tExpected SETTINGS frame, got %T\n", frame)
		return false
	}
	fmt.Println("\tReceived client SETTINGS")

	settingsFrame.ForeachSetting(func(s http2.Setting) error {
		fmt.Printf("\tClient setting: %v=%v\n", s.ID, s.Val)
		return nil
	})

	fmt.Println("\tSending SETTINGS ACK")
	if err := framer.WriteSettingsAck(); err != nil {
		fmt.Printf("\tWrite settings ACK error: %v\n", err)
		return false
	}

	fmt.Println("\tWaiting for client SETTINGS ACK (may receive other frames first)")
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			fmt.Printf("\tRead settings error: %v\n", err)
			return false
		}

		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				fmt.Println("\tReceived client SETTINGS ACK")
				return true
			}
			fmt.Println("\tReceived another SETTINGS frame (not ACK)")

		case *http2.WindowUpdateFrame:
			fmt.Printf("\tReceived WINDOW_UPDATE (stream=%d, increment=%d)\n", f.StreamID, f.Increment)
			if err := handleWindowUpdate(f, state); err != nil {
				fmt.Printf("\tError processing WINDOW_UPDATE: %v\n", err)
				return false
			}

		case *http2.HeadersFrame:
			fmt.Printf("\tReceived HEADERS frame (stream=%d)\n", f.StreamID)
			if err := handleHeadersFrame(f, state); err != nil {
				fmt.Printf("\tError processing HEADERS: %v\n", err)
				return false
			}

		default:
			fmt.Printf("\tReceived unexpected frame type %T while waiting for SETTINGS ACK\n", frame)
			if err := processFrame(frame, state); err != nil {
				fmt.Printf("\tError processing frame: %v\n", err)
				return false
			}
		}
	}
}

type ConnectionState struct {
	framer       *http2.Framer
	streams      map[uint32]*Stream
	hpackDecoder *hpack.Decoder
	remoteAddr   net.Addr
	mu           sync.Mutex
}

type Stream struct {
	id      uint32
	method  string
	scheme  string
	path    string
	query   url.Values
	headers map[string]string
	body    []byte
	done    bool
}

func processFrame(frame http2.Frame, state *ConnectionState) error {
	switch f := frame.(type) {
	case *http2.HeadersFrame:
		return handleHeadersFrame(f, state)

	case *http2.DataFrame:
		return handleDataFrame(f, state)

	case *http2.PingFrame:
		return handlePingFrame(f, state)

	case *http2.WindowUpdateFrame:
		return handleWindowUpdate(f, state)

	case *http2.RSTStreamFrame:
		return handleRSTStream(f, state)

	case *http2.GoAwayFrame:
		return handleGoAway(f, state)

	default:
		return nil
	}
}

func handleHeadersFrame(frame *http2.HeadersFrame, state *ConnectionState) error {
	streamID := frame.StreamID

	headerBlock := frame.HeaderBlockFragment()

	if !frame.HeadersEnded() {
		for {
			f, err := state.framer.ReadFrame()
			if err != nil {
				return err
			}

			cont, ok := f.(*http2.ContinuationFrame)
			if !ok || cont.StreamID != streamID {
				return fmt.Errorf("expected CONTINUATION")
			}

			headerBlock = append(headerBlock, cont.HeaderBlockFragment()...)

			if cont.HeadersEnded() {
				break
			}
		}
	}

	headers, err := state.hpackDecoder.DecodeFull(headerBlock)
	if err != nil {
		return err
	}

	stream := &Stream{
		id:      streamID,
		headers: make(map[string]string),
	}

	for _, hf := range headers {
		switch hf.Name {
		case ":method":
			stream.method = hf.Value
		case ":path":
			stream.path = hf.Value
		case ":scheme":
			stream.scheme = hf.Value
		case ":authority":
			stream.headers["host"] = hf.Value
		default:
			stream.headers[hf.Name] = hf.Value
		}
	}

	if parsedURL, err := url.Parse(stream.path); err == nil {
		stream.query = parsedURL.Query()
		stream.path = parsedURL.Path
	} else {
		stream.query = url.Values{}
	}

	state.mu.Lock()
	state.streams[streamID] = stream
	state.mu.Unlock()

	if frame.StreamEnded() {
		stream.done = true
		return handleRequest(stream, state)
	}

	return nil
}

func handleDataFrame(frame *http2.DataFrame, state *ConnectionState) error {
	streamID := frame.StreamID

	state.mu.Lock()
	stream, exists := state.streams[streamID]
	state.mu.Unlock()

	if !exists {
		return fmt.Errorf("stream %d not found", streamID)
	}

	stream.body = append(stream.body, frame.Data()...)

	if frame.StreamEnded() {
		stream.done = true
		return handleRequest(stream, state)
	}
	return nil
}

type MyResponse struct {
	Hostname   string            `json:"hostname"`
	Headers    map[string]string `json:"headers"`
	Url        string            `json:"url"`
	Host       string            `json:"host"`
	Method     string            `json:"method"`
	RemoteAddr string            `json:"remoteAddr"`
}

func myResponse(remoteAddr net.Addr, stream *Stream) MyResponse {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "undefined"
	}

	headers := make(map[string]string, len(stream.headers))
	maps.Copy(headers, stream.headers)
	host := headers["host"]
	delete(headers, "host")

	url := fmt.Sprintf("%s://%s%s",
		stream.scheme,
		host,
		stream.path,
	)

	return MyResponse{
		Hostname:   hostname,
		RemoteAddr: remoteAddr.String(),
		Headers:    headers,
		Url:        url,
		Host:       host,
		Method:     stream.method,
	}
}

func handleRequest(stream *Stream, state *ConnectionState) error {
	fmt.Printf("Request: %s %s\n", stream.method, stream.path)

	responseBody, contentType := handleReq(stream, state)

	headers := []hpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "content-type", Value: contentType},
		{Name: "content-length", Value: fmt.Sprintf("%d", len(responseBody))},
	}

	var headerBuf bytes.Buffer
	encoder := hpack.NewEncoder(&headerBuf)

	for _, hf := range headers {
		encoder.WriteField(hf)
	}

	err := state.framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      stream.id,
		BlockFragment: headerBuf.Bytes(),
		EndHeaders:    true,
		EndStream:     false,
	})
	if err != nil {
		return err
	}

	err = state.framer.WriteData(stream.id, true, responseBody)
	if err != nil {
		return err
	}

	state.mu.Lock()
	delete(state.streams, stream.id)
	state.mu.Unlock()

	return nil
}

func handlePingFrame(frame *http2.PingFrame, state *ConnectionState) error {
	return state.framer.WritePing(true, frame.Data)
}

func handleWindowUpdate(frame *http2.WindowUpdateFrame, state *ConnectionState) error {
	return nil
}

func handleRSTStream(frame *http2.RSTStreamFrame, state *ConnectionState) error {
	state.mu.Lock()
	delete(state.streams, frame.StreamID)
	state.mu.Unlock()

	fmt.Printf("Stream %d reset with error code: %v\n", frame.StreamID, frame.ErrCode)
	return nil
}

func handleGoAway(frame *http2.GoAwayFrame, state *ConnectionState) error {
	fmt.Printf("Received GOAWAY: LastStreamID=%d, ErrCode=%v\n", frame.LastStreamID, frame.ErrCode)
	return fmt.Errorf("connection closing: GOAWAY received")
}
