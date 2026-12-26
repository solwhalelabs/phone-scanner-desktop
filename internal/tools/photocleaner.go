package tools

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

var pngSig = []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}

type PhotoCleanResult struct {
	Filename        string   `json:"filename"`
	CleanFilename   string   `json:"cleanFilename"`
	Format          string   `json:"format"`
	MimeType        string   `json:"mimeType"`
	OriginalBytes   int      `json:"originalBytes"`
	CleanedBytes    int      `json:"cleanedBytes"`
	BytesRemoved    int      `json:"bytesRemoved"`
	GPSFound        bool     `json:"gpsFound"`
	CameraInfoFound bool     `json:"cameraInfoFound"`
	RemovedSegments []string `json:"removedSegments"`
	DataBase64      string   `json:"dataBase64"`
}

func CleanPhotoMetadata(filename string, raw []byte) (*PhotoCleanResult, error) {
	if len(raw) < 12 {
		return nil, errors.New("file is too small to be a valid JPEG or PNG")
	}
	base := filepath.Base(strings.TrimSpace(filename))
	if base == "" || base == "." || base == "/" {
		base = "photo"
	}

	if raw[0] == 0xFF && raw[1] == 0xD8 {
		cleaned, removed, gpsFound, camFound, err := stripJPEG(raw)
		if err != nil {
			return nil, err
		}
		return &PhotoCleanResult{
			Filename:        base,
			CleanFilename:   "clean-" + base,
			Format:          "JPEG",
			MimeType:        "image/jpeg",
			OriginalBytes:   len(raw),
			CleanedBytes:    len(cleaned),
			BytesRemoved:    len(raw) - len(cleaned),
			GPSFound:        gpsFound,
			CameraInfoFound: camFound,
			RemovedSegments: removed,
			DataBase64:      base64.StdEncoding.EncodeToString(cleaned),
		}, nil
	}

	if bytes.Equal(raw[:8], pngSig) {
		cleaned, removed, gpsFound, camFound, err := stripPNG(raw)
		if err != nil {
			return nil, err
		}
		return &PhotoCleanResult{
			Filename:        base,
			CleanFilename:   "clean-" + base,
			Format:          "PNG",
			MimeType:        "image/png",
			OriginalBytes:   len(raw),
			CleanedBytes:    len(cleaned),
			BytesRemoved:    len(raw) - len(cleaned),
			GPSFound:        gpsFound,
			CameraInfoFound: camFound,
			RemovedSegments: removed,
			DataBase64:      base64.StdEncoding.EncodeToString(cleaned),
		}, nil
	}

	return nil, errors.New("unsupported file format (JPEG and PNG supported)")
}

func stripJPEG(raw []byte) ([]byte, []string, bool, bool, error) {
	var out bytes.Buffer
	out.Write(raw[:2]) // SOI 0xFFD8

	pos := 2
	var removed []string
	gpsFound := false
	camFound := false

	for pos < len(raw) {
		if raw[pos] != 0xFF {
			return nil, nil, false, false, errors.New("invalid JPEG marker alignment")
		}
		for pos < len(raw) && raw[pos] == 0xFF {
			pos++
		}
		if pos >= len(raw) {
			break
		}
		marker := raw[pos]
		pos++

		// Standalone markers without length
		if marker == 0xD9 { // EOI
			out.WriteByte(0xFF)
			out.WriteByte(0xD9)
			break
		}
		if marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7) {
			out.WriteByte(0xFF)
			out.WriteByte(marker)
			continue
		}

		if pos+2 > len(raw) {
			return nil, nil, false, false, errors.New("truncated JPEG segment length")
		}
		segLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		if segLen < 2 || pos+segLen > len(raw) {
			return nil, nil, false, false, errors.New("invalid JPEG segment length")
		}
		segData := raw[pos : pos+segLen] // includes 2-byte length
		pos += segLen

		// Start of Scan: copy header and all remaining entropy-coded image bytes through EOI
		if marker == 0xDA {
			out.WriteByte(0xFF)
			out.WriteByte(marker)
			out.Write(segData)
			out.Write(raw[pos:])
			break
		}

		// Strip APP1..APP15 (0xE1..0xEF) and COM (0xFE)
		if (marker >= 0xE1 && marker <= 0xEF) || marker == 0xFE {
			payload := segData[2:]
			label := describeJPEGMetadata(marker, payload, &gpsFound, &camFound)
			removed = append(removed, label)
			continue
		}

		out.WriteByte(0xFF)
		out.WriteByte(marker)
		out.Write(segData)
	}

	return out.Bytes(), removed, gpsFound, camFound, nil
}

func describeJPEGMetadata(marker byte, payload []byte, gpsFound, camFound *bool) string {
	if marker == 0xFE {
		return fmt.Sprintf("COM comment (%d B)", len(payload))
	}
	appNum := int(marker - 0xE0)
	if marker == 0xE1 && bytes.HasPrefix(payload, []byte("Exif\x00\x00")) {
		if detectExifGPS(payload[6:]) {
			*gpsFound = true
		}
		if len(payload) > 20 {
			*camFound = true
		}
		if *gpsFound {
			return fmt.Sprintf("APP1 EXIF + GPS (%d B)", len(payload))
		}
		return fmt.Sprintf("APP1 EXIF (%d B)", len(payload))
	}
	if marker == 0xE1 && bytes.Contains(payload, []byte("http://ns.adobe.com/xap/")) {
		if bytes.Contains(payload, []byte("GPSLatitude")) || bytes.Contains(payload, []byte("GPSLongitude")) {
			*gpsFound = true
		}
		return fmt.Sprintf("APP1 XMP (%d B)", len(payload))
	}
	if marker == 0xED {
		return fmt.Sprintf("APP13 IPTC/Photoshop (%d B)", len(payload))
	}
	if marker == 0xE2 && bytes.HasPrefix(payload, []byte("ICC_PROFILE")) {
		return fmt.Sprintf("APP2 ICC Profile (%d B)", len(payload))
	}
	return fmt.Sprintf("APP%d metadata (%d B)", appNum, len(payload))
}

// detectExifGPS scans the TIFF IFD0 in an EXIF payload for GPSInfoIFDPointer tag 0x8825.
func detectExifGPS(tiff []byte) bool {
	if len(tiff) < 8 {
		return false
	}
	var order binary.ByteOrder
	switch string(tiff[:2]) {
	case "II":
		order = binary.LittleEndian
	case "MM":
		order = binary.BigEndian
	default:
		return bytes.Contains(tiff, []byte("GPS"))
	}
	ifdOffset := int(order.Uint32(tiff[4:8]))
	if ifdOffset < 8 || ifdOffset+2 > len(tiff) {
		return false
	}
	count := int(order.Uint16(tiff[ifdOffset : ifdOffset+2]))
	entryStart := ifdOffset + 2
	for i := 0; i < count; i++ {
		off := entryStart + i*12
		if off+12 > len(tiff) {
			break
		}
		tag := order.Uint16(tiff[off : off+2])
		if tag == 0x8825 { // GPSInfoIFDPointer
			return true
		}
	}
	return false
}

func stripPNG(raw []byte) ([]byte, []string, bool, bool, error) {
	var out bytes.Buffer
	out.Write(pngSig)

	pos := 8
	var removed []string
	gpsFound := false
	camFound := false

	keepChunks := map[string]bool{
		"IHDR": true,
		"PLTE": true,
		"IDAT": true,
		"IEND": true,
		"tRNS": true,
		"sRGB": true,
		"gAMA": true,
		"cHRM": true,
		"acTL": true,
		"fcTL": true,
		"fdAT": true,
	}

	for pos < len(raw) {
		if pos+12 > len(raw) {
			return nil, nil, false, false, errors.New("truncated PNG chunk")
		}
		length := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
		chunkType := string(raw[pos+4 : pos+8])
		total := 12 + length
		if length < 0 || pos+total > len(raw) {
			return nil, nil, false, false, errors.New("invalid PNG chunk length")
		}
		chunkBytes := raw[pos : pos+total]
		data := raw[pos+8 : pos+8+length]
		pos += total

		if keepChunks[chunkType] {
			out.Write(chunkBytes)
			if chunkType == "IEND" {
				break
			}
			continue
		}

		if chunkType == "eXIf" {
			camFound = true
			if detectExifGPS(data) {
				gpsFound = true
			}
		} else if bytes.Contains(bytes.ToLower(data), []byte("gps")) {
			gpsFound = true
		}
		removed = append(removed, fmt.Sprintf("%s (%d B)", chunkType, length))
	}

	return out.Bytes(), removed, gpsFound, camFound, nil
}
