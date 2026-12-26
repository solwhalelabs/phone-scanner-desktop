package tools

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"testing"

	"github.com/solwhalelabs/phone-scanner-desktop/internal/indicators"
)

func TestPassGenPasswordAndPassphrase(t *testing.T) {
	res, err := GeneratePassword(PassGenRequest{
		Mode:    "password",
		Length:  24,
		Upper:   true,
		Lower:   true,
		Digits:  true,
		Symbols: true,
		Count:   3,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Value) != 24 {
		t.Fatalf("expected length 24, got %d", len(res.Value))
	}
	if len(res.Alternatives) != 2 {
		t.Fatalf("expected 2 alternatives, got %d", len(res.Alternatives))
	}
	if res.EntropyBits < 100 || res.Strength != "Extreme" {
		t.Fatalf("expected Extreme strength >=100 bits, got %.1f (%s)", res.EntropyBits, res.Strength)
	}

	pp, err := GeneratePassword(PassGenRequest{
		Mode:          "passphrase",
		Words:         5,
		Separator:     "-",
		Capitalize:    true,
		IncludeNumber: true,
	})
	if err != nil {
		t.Fatalf("passphrase error: %v", err)
	}
	if pp.Mode != "passphrase" || pp.EntropyBits < 40 {
		t.Fatalf("unexpected passphrase result: %+v", pp)
	}
}

func TestScamShieldOfflineHeuristics(t *testing.T) {
	domIdx, err := indicators.LoadDomainIndex()
	if err != nil {
		t.Fatalf("load indicators: %v", err)
	}

	phish, err := CheckURL(context.Background(), ScamShieldRequest{
		Input: "http://paypal-login-alert.tk/reset",
		Live:  false,
	}, domIdx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if phish.Verdict != "high" || phish.Score < 45 {
		t.Fatalf("expected high risk verdict, got %s (%d)", phish.Verdict, phish.Score)
	}

	clean, err := CheckURL(context.Background(), ScamShieldRequest{
		Input: "https://solwhalelabs.com",
		Live:  false,
	}, domIdx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if clean.Verdict != "clean" {
		t.Fatalf("expected clean verdict, got %s (%d)", clean.Verdict, clean.Score)
	}
}

func TestPhotoCleanerStripsJPEGExifAndGPS(t *testing.T) {
	// Build minimal valid JPEG with APP1 EXIF containing TIFF GPSInfoIFDPointer (0x8825) + COM segment
	var exifPayload bytes.Buffer
	exifPayload.WriteString("Exif\x00\x00")
	// Little-endian TIFF header: II, 0x002A, offset 8
	exifPayload.Write([]byte{'I', 'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00})
	// IFD0: 1 entry, tag 0x8825 (GPSInfoIFDPointer)
	exifPayload.Write([]byte{0x01, 0x00})
	exifPayload.Write([]byte{0x25, 0x88, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00})

	var jpg bytes.Buffer
	jpg.Write([]byte{0xFF, 0xD8}) // SOI
	// APP1
	jpg.Write([]byte{0xFF, 0xE1})
	_ = binary.Write(&jpg, binary.BigEndian, uint16(exifPayload.Len()+2))
	jpg.Write(exifPayload.Bytes())
	// COM
	comment := []byte("secret-camera-note")
	jpg.Write([]byte{0xFF, 0xFE})
	_ = binary.Write(&jpg, binary.BigEndian, uint16(len(comment)+2))
	jpg.Write(comment)
	// SOS + dummy entropy + EOI
	jpg.Write([]byte{0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x11, 0x22, 0xFF, 0xD9})

	res, err := CleanPhotoMetadata("holiday.jpg", jpg.Bytes())
	if err != nil {
		t.Fatalf("clean jpeg failed: %v", err)
	}
	if !res.GPSFound {
		t.Fatalf("expected GPSFound=true")
	}
	if res.BytesRemoved <= 0 || len(res.RemovedSegments) != 2 {
		t.Fatalf("expected 2 removed segments, got %+v", res.RemovedSegments)
	}
	cleaned, err := base64.StdEncoding.DecodeString(res.DataBase64)
	if err != nil {
		t.Fatalf("decode cleaned base64: %v", err)
	}
	if bytes.Contains(cleaned, []byte("Exif")) || bytes.Contains(cleaned, comment) {
		t.Fatalf("cleaned JPEG still contains EXIF or comment bytes")
	}
}

func TestPhotoCleanerStripsPNGTextChunks(t *testing.T) {
	makeChunk := func(typ string, data []byte) []byte {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.BigEndian, uint32(len(data)))
		b.WriteString(typ)
		b.Write(data)
		b.Write([]byte{0, 0, 0, 0}) // dummy CRC for unit test
		return b.Bytes()
	}

	var png bytes.Buffer
	png.Write(pngSig)
	png.Write(makeChunk("IHDR", make([]byte, 13)))
	png.Write(makeChunk("tEXt", []byte("GPSPosition\x0051.5074,-0.1278")))
	png.Write(makeChunk("IDAT", []byte{0x01, 0x02}))
	png.Write(makeChunk("IEND", nil))

	res, err := CleanPhotoMetadata("shot.png", png.Bytes())
	if err != nil {
		t.Fatalf("clean png failed: %v", err)
	}
	if !res.GPSFound || len(res.RemovedSegments) != 1 {
		t.Fatalf("expected GPSFound and 1 removed chunk, got %+v", res)
	}
	cleaned, _ := base64.StdEncoding.DecodeString(res.DataBase64)
	if bytes.Contains(cleaned, []byte("GPSPosition")) {
		t.Fatalf("cleaned PNG still contains GPSPosition")
	}
}

func TestRoomSweepRejectsExternalSubnet(t *testing.T) {
	_, err := RunRoomSweep(context.Background(), RoomSweepRequest{Subnet: "8.8.8.0/24"})
	if err == nil {
		t.Fatalf("expected error for non-LAN subnet")
	}
}
