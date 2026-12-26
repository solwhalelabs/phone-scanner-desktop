package tools

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// parsePlist decodes an XML or binary Apple property list into Go values
// (map[string]any, []any, string, bool, int64, float64, []byte, time.Time).
func parsePlist(data []byte) (any, error) {
	if bytes.HasPrefix(data, []byte("bplist00")) {
		return parseBinaryPlist(data)
	}
	return parseXMLPlist(data)
}

type xmlNode struct {
	XMLName  xml.Name
	Text     string    `xml:",chardata"`
	Children []xmlNode `xml:",any"`
}

func parseXMLPlist(data []byte) (any, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return nil, errors.New("no plist root")
			}
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "plist" {
			var root xmlNode
			root.XMLName = se.Name
			// decode children of plist
			var wrapper struct {
				Children []xmlNode `xml:",any"`
			}
			if err := dec.DecodeElement(&wrapper, &se); err != nil {
				return nil, err
			}
			if len(wrapper.Children) == 0 {
				return nil, errors.New("empty plist")
			}
			return xmlValue(wrapper.Children[0]), nil
		}
	}
}

func xmlValue(n xmlNode) any {
	switch n.XMLName.Local {
	case "dict":
		m := make(map[string]any)
		key := ""
		haveKey := false
		for _, c := range n.Children {
			if c.XMLName.Local == "key" {
				key = strings.TrimSpace(c.Text)
				haveKey = true
				continue
			}
			if haveKey {
				m[key] = xmlValue(c)
				haveKey = false
			}
		}
		return m
	case "array":
		arr := make([]any, 0, len(n.Children))
		for _, c := range n.Children {
			arr = append(arr, xmlValue(c))
		}
		return arr
	case "true":
		return true
	case "false":
		return false
	case "integer":
		v, _ := strconv.ParseInt(strings.TrimSpace(n.Text), 10, 64)
		return v
	case "real":
		v, _ := strconv.ParseFloat(strings.TrimSpace(n.Text), 64)
		return v
	case "date":
		t, _ := time.Parse(time.RFC3339, strings.TrimSpace(n.Text))
		return t
	default:
		return strings.TrimSpace(n.Text)
	}
}

type bplist struct {
	data    []byte
	offsets []int
	refSize int
}

func parseBinaryPlist(data []byte) (any, error) {
	if len(data) < 8+32 {
		return nil, errors.New("binary plist too short")
	}
	tr := data[len(data)-32:]
	offSize := int(tr[6])
	refSize := int(tr[7])
	numObjects := binary.BigEndian.Uint64(tr[8:16])
	top := binary.BigEndian.Uint64(tr[16:24])
	tableOff := binary.BigEndian.Uint64(tr[24:32])
	if offSize < 1 || offSize > 8 || refSize < 1 || refSize > 8 {
		return nil, errors.New("bad binary plist trailer")
	}
	if numObjects == 0 || numObjects > 5_000_000 || tableOff >= uint64(len(data)) {
		return nil, errors.New("bad binary plist table")
	}
	end := tableOff + numObjects*uint64(offSize)
	if end > uint64(len(data)-32) {
		return nil, errors.New("binary plist table out of range")
	}
	offsets := make([]int, numObjects)
	for i := uint64(0); i < numObjects; i++ {
		offsets[i] = int(readBE(data[tableOff+i*uint64(offSize):], offSize))
	}
	bp := &bplist{data: data, offsets: offsets, refSize: refSize}
	if top >= numObjects {
		return nil, errors.New("bad top object")
	}
	return bp.object(int(top), 0)
}

func readBE(b []byte, n int) uint64 {
	var v uint64
	for i := 0; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v
}

func (bp *bplist) length(pos int, low byte) (int, int, error) {
	if low != 0x0F {
		return int(low), pos, nil
	}
	if pos >= len(bp.data) {
		return 0, pos, errors.New("truncated length")
	}
	m := bp.data[pos]
	if m>>4 != 0x1 {
		return 0, pos, errors.New("bad length marker")
	}
	n := 1 << (m & 0x0F)
	pos++
	if pos+n > len(bp.data) {
		return 0, pos, errors.New("truncated length")
	}
	return int(readBE(bp.data[pos:], n)), pos + n, nil
}

func (bp *bplist) object(idx int, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("plist nesting too deep")
	}
	if idx < 0 || idx >= len(bp.offsets) {
		return nil, errors.New("object index out of range")
	}
	pos := bp.offsets[idx]
	if pos < 8 || pos >= len(bp.data)-32 {
		return nil, errors.New("object offset out of range")
	}
	marker := bp.data[pos]
	pos++
	hi, low := marker>>4, marker&0x0F
	switch hi {
	case 0x0:
		switch low {
		case 0x08:
			return false, nil
		case 0x09:
			return true, nil
		}
		return nil, nil
	case 0x1:
		n := 1 << low
		if pos+n > len(bp.data) {
			return nil, errors.New("truncated int")
		}
		return int64(readBE(bp.data[pos:], n)), nil
	case 0x2:
		n := 1 << low
		if pos+n > len(bp.data) {
			return nil, errors.New("truncated real")
		}
		if n == 4 {
			return float64(0), nil
		}
		return float64(0), nil
	case 0x3:
		return nil, nil
	case 0x4:
		n, p, err := bp.length(pos, low)
		if err != nil || p+n > len(bp.data) {
			return nil, errors.New("truncated data")
		}
		return append([]byte(nil), bp.data[p:p+n]...), nil
	case 0x5:
		n, p, err := bp.length(pos, low)
		if err != nil || p+n > len(bp.data) {
			return nil, errors.New("truncated string")
		}
		return string(bp.data[p : p+n]), nil
	case 0x6:
		n, p, err := bp.length(pos, low)
		if err != nil || p+2*n > len(bp.data) {
			return nil, errors.New("truncated utf16 string")
		}
		u := make([]uint16, n)
		for i := 0; i < n; i++ {
			u[i] = binary.BigEndian.Uint16(bp.data[p+2*i:])
		}
		return string(utf16.Decode(u)), nil
	case 0x8:
		n := int(low) + 1
		if pos+n > len(bp.data) {
			return nil, errors.New("truncated uid")
		}
		return int64(readBE(bp.data[pos:], n)), nil
	case 0xA, 0xC:
		n, p, err := bp.length(pos, low)
		if err != nil || p+n*bp.refSize > len(bp.data) {
			return nil, errors.New("truncated array")
		}
		arr := make([]any, 0, n)
		for i := 0; i < n; i++ {
			ref := int(readBE(bp.data[p+i*bp.refSize:], bp.refSize))
			v, err := bp.object(ref, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		return arr, nil
	case 0xD:
		n, p, err := bp.length(pos, low)
		if err != nil || p+2*n*bp.refSize > len(bp.data) {
			return nil, errors.New("truncated dict")
		}
		m := make(map[string]any, n)
		for i := 0; i < n; i++ {
			kref := int(readBE(bp.data[p+i*bp.refSize:], bp.refSize))
			vref := int(readBE(bp.data[p+(n+i)*bp.refSize:], bp.refSize))
			k, err := bp.object(kref, depth+1)
			if err != nil {
				return nil, err
			}
			v, err := bp.object(vref, depth+1)
			if err != nil {
				return nil, err
			}
			if ks, ok := k.(string); ok {
				m[ks] = v
			}
		}
		return m, nil
	}
	return nil, errors.New("unknown plist marker")
}

func plistDict(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func plistStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return v
	case int64:
		return strconv.FormatInt(v, 10)
	}
	return ""
}

func plistBoolValue(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	switch v := m[key].(type) {
	case bool:
		return v, true
	case int64:
		return v != 0, true
	}
	return false, false
}

func plistStrings(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}
