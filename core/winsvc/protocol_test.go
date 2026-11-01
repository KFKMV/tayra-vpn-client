package winsvc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

// TestFrameRoundTrip — кадр: 4 байта длины little-endian, затем тело; два кадра подряд читаются по отдельности.
func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	for _, body := range []string{`{"id":1,"method":"hello"}`, `{"id":2,"method":"status"}`} {
		if err := WriteFrame(&buf, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if got := binary.LittleEndian.Uint32(buf.Bytes()[:4]); got != 25 {
		t.Fatalf("length prefix %d, want 25", got)
	}
	for _, want := range []string{`{"id":1,"method":"hello"}`, `{"id":2,"method":"status"}`} {
		got, err := ReadFrame(&buf)
		if err != nil || string(got) != want {
			t.Fatalf("frame %q, %v; want %q", got, err, want)
		}
	}
	if _, err := ReadFrame(&buf); !errors.Is(err, io.EOF) {
		t.Fatalf("after the last frame: %v, want io.EOF", err)
	}
}

// TestFrameLimits — длина 0 и больше 16 МиБ — ipc_frame_too_large и при записи, и при чтении (тело тогда не
// читается); обрыв посреди кадра — io.ErrUnexpectedEOF, а не тихий конец.
func TestFrameLimits(t *testing.T) {
	for _, n := range []int{0, MaxFrame + 1} {
		if err := WriteFrame(io.Discard, make([]byte, n)); errCode(err) != CodeFrameTooLarge {
			t.Errorf("write %d bytes: %v", n, err)
		}
		hdr := binary.LittleEndian.AppendUint32(nil, uint32(n))
		if _, err := ReadFrame(bytes.NewReader(hdr)); errCode(err) != CodeFrameTooLarge {
			t.Errorf("read %d bytes: %v", n, err)
		}
	}
	if err := WriteFrame(io.Discard, make([]byte, MaxFrame)); err != nil {
		t.Errorf("frame of exactly MaxFrame: %v", err)
	}
	cut := append(binary.LittleEndian.AppendUint32(nil, 10), "short"...)
	if _, err := ReadFrame(bytes.NewReader(cut)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("cut frame: %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{1, 0})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("cut header: %v", err)
	}
}

func errCode(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
