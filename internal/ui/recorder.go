package ui

import (
	"bytes"
	"io"
	"net/http"
)

type recorder struct {
	code int
	hdr  http.Header
	buf  bytes.Buffer
}

func newRecorder() *recorder { return &recorder{code: 200, hdr: http.Header{}} }

func (r *recorder) Header() http.Header         { return r.hdr }
func (r *recorder) Write(b []byte) (int, error) { return r.buf.Write(b) }
func (r *recorder) WriteHeader(c int)           { r.code = c }

func (r *recorder) result(req *http.Request) *http.Response {
	return &http.Response{
		StatusCode: r.code, Status: http.StatusText(r.code), Header: r.hdr, Request: req,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Body: io.NopCloser(bytes.NewReader(r.buf.Bytes())), ContentLength: int64(r.buf.Len()),
	}
}

// ServiceTransport превращает http.RoundTripper (канал службы) в обработчик для сервера интерфейса.
type ServiceTransport struct{ RT http.RoundTripper }

func (s ServiceTransport) ServeHTTP(w http.ResponseWriter, r *http.Request) {}

// RoundTrip пересылает запрос службе.
func (s ServiceTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return s.RT.RoundTrip(r)
}
