package tools

import (
	"crypto/rand"
	"errors"
	"math"
	"math/big"
	"strconv"
	"strings"
)

const (
	charsUpper        = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	charsUpperNoAmbig = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	charsLower        = "abcdefghijklmnopqrstuvwxyz"
	charsLowerNoAmbig = "abcdefghijkmnopqrstuvwxyz"
	charsDigits       = "0123456789"
	charsDigitsNoAmb  = "23456789"
	charsSymbols      = "!@#$%^&*()-_=+[]{}|;:,.<>?"
)

// 256 clean, memorable words for local passphrase generation (8 bits/word).
var wordlist = []string{
	"acorn", "agate", "alder", "amber", "anchor", "anvil", "apex", "apron",
	"arbor", "arch", "arrow", "aspen", "atlas", "atoll", "audio", "aurora",
	"badge", "baker", "balsa", "banjo", "barge", "basil", "basin", "beacon",
	"beech", "berry", "bison", "blade", "bloom", "board", "boulder", "bramble",
	"brass", "breeze", "brick", "bridge", "brook", "brush", "cabin", "cable",
	"cactus", "cairn", "camel", "canal", "canoe", "canyon", "caper", "carbon",
	"cargo", "carve", "cedar", "chalk", "charm", "chest", "chime", "cider",
	"cinder", "citrus", "clasp", "cliff", "clock", "cloud", "clover", "cobalt",
	"comet", "compass", "copper", "coral", "corgi", "crane", "creek", "crest",
	"crisp", "crown", "crystal", "cypress", "dagger", "daisy", "delta", "denim",
	"depot", "desert", "diode", "diver", "dolphin", "domino", "draft", "drake",
	"drift", "drizzle", "drum", "dune", "eagle", "earth", "ebony", "echo",
	"eddy", "elder", "ember", "emerald", "engine", "epoch", "fable", "falcon",
	"fennel", "fern", "ferry", "fiber", "field", "finch", "fjord", "flame",
	"flint", "flora", "flute", "focus", "forest", "forge", "fossil", "fox",
	"frost", "gable", "galaxy", "garnet", "geyser", "ginger", "glacier", "glade",
	"glint", "globe", "granite", "gravel", "grove", "harbor", "harvest", "hawk",
	"hazel", "hearth", "helium", "heron", "hollow", "horizon", "husky", "ibex",
	"icicle", "indigo", "ingot", "inlet", "iris", "iron", "island", "ivory",
	"jacket", "jade", "jaguar", "jasper", "jigsaw", "juniper", "kayak", "kelp",
	"kernel", "kestrel", "kettle", "kiln", "kite", "knoll", "koala", "lagoon",
	"lantern", "larch", "laser", "lattice", "laurel", "ledge", "lemon", "lichen",
	"lilac", "linden", "linen", "lizard", "lotus", "lumber", "lunar", "lynx",
	"magnet", "magpie", "mango", "maple", "marble", "marsh", "marten", "meadow",
	"mercury", "mesa", "meteor", "mica", "millet", "mineral", "mint", "mirror",
	"monarch", "monolith", "moose", "moss", "moth", "mulberry", "nebula", "nectar",
	"needle", "nettle", "nickel", "nimbus", "north", "nutmeg", "oak", "oasis",
	"obsidian", "ocelot", "ochre", "olive", "onyx", "opal", "orbit", "orchid",
	"oriole", "osprey", "otter", "outpost", "owl", "oyster", "paddle", "palace",
	"panda", "panther", "papaya", "parchment", "pebble", "pelican", "pepper", "perch",
}

type PassGenRequest struct {
	Mode          string `json:"mode"`
	Length        int    `json:"length"`
	Upper         bool   `json:"upper"`
	Lower         bool   `json:"lower"`
	Digits        bool   `json:"digits"`
	Symbols       bool   `json:"symbols"`
	NoAmbiguous   bool   `json:"noAmbiguous"`
	Words         int    `json:"words"`
	Separator     string `json:"separator"`
	Capitalize    bool   `json:"capitalize"`
	IncludeNumber bool   `json:"includeNumber"`
	Count         int    `json:"count"`
}

type PassGenResult struct {
	Mode        string   `json:"mode"`
	Value       string   `json:"value"`
	Alternatives []string `json:"alternatives"`
	EntropyBits float64  `json:"entropyBits"`
	Strength    string   `json:"strength"`
	Length      int      `json:"length"`
}

func GeneratePassword(req PassGenRequest) (*PassGenResult, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "password"
	}
	count := req.Count
	if count < 1 {
		count = 1
	}
	if count > 6 {
		count = 6
	}

	if mode == "passphrase" {
		words := req.Words
		if words == 0 {
			words = 5
		}
		if words < 3 || words > 10 {
			return nil, errors.New("word count must be between 3 and 10")
		}
		sep := req.Separator
		if sep == "" {
			sep = "-"
		}
		if len(sep) > 3 {
			sep = sep[:3]
		}
		vals := make([]string, 0, count)
		for i := 0; i < count; i++ {
			p, err := makePassphrase(words, sep, req.Capitalize, req.IncludeNumber)
			if err != nil {
				return nil, err
			}
			vals = append(vals, p)
		}
		bits := float64(words) * math.Log2(float64(len(wordlist)))
		if req.IncludeNumber {
			bits += math.Log2(90)
		}
		bits = math.Round(bits*10) / 10
		return &PassGenResult{
			Mode:         "passphrase",
			Value:        vals[0],
			Alternatives: vals[1:],
			EntropyBits:  bits,
			Strength:     strengthLabel(bits),
			Length:       len(vals[0]),
		}, nil
	}

	length := req.Length
	if length == 0 {
		length = 20
	}
	if length < 8 || length > 128 {
		return nil, errors.New("password length must be between 8 and 128")
	}

	var sets []string
	if req.Upper {
		if req.NoAmbiguous {
			sets = append(sets, charsUpperNoAmbig)
		} else {
			sets = append(sets, charsUpper)
		}
	}
	if req.Lower {
		if req.NoAmbiguous {
			sets = append(sets, charsLowerNoAmbig)
		} else {
			sets = append(sets, charsLower)
		}
	}
	if req.Digits {
		if req.NoAmbiguous {
			sets = append(sets, charsDigitsNoAmb)
		} else {
			sets = append(sets, charsDigits)
		}
	}
	if req.Symbols {
		sets = append(sets, charsSymbols)
	}
	if len(sets) == 0 {
		sets = []string{charsUpper, charsLower, charsDigits, charsSymbols}
	}

	pool := strings.Join(sets, "")
	vals := make([]string, 0, count)
	for i := 0; i < count; i++ {
		pw, err := makePassword(length, sets, pool)
		if err != nil {
			return nil, err
		}
		vals = append(vals, pw)
	}

	bits := math.Round(float64(length)*math.Log2(float64(len(pool)))*10) / 10
	return &PassGenResult{
		Mode:         "password",
		Value:        vals[0],
		Alternatives: vals[1:],
		EntropyBits:  bits,
		Strength:     strengthLabel(bits),
		Length:       length,
	}, nil
}

func makePassword(length int, sets []string, pool string) (string, error) {
	out := make([]byte, length)
	idx := 0
	for _, s := range sets {
		if idx >= length {
			break
		}
		c, err := pickByte(s)
		if err != nil {
			return "", err
		}
		out[idx] = c
		idx++
	}
	for ; idx < length; idx++ {
		c, err := pickByte(pool)
		if err != nil {
			return "", err
		}
		out[idx] = c
	}
	// Fisher-Yates shuffle using crypto/rand
	for i := len(out) - 1; i > 0; i-- {
		j, err := randInt(i + 1)
		if err != nil {
			return "", err
		}
		out[i], out[j] = out[j], out[i]
	}
	return string(out), nil
}

func makePassphrase(words int, sep string, capitalize, includeNumber bool) (string, error) {
	parts := make([]string, words)
	for i := 0; i < words; i++ {
		idx, err := randInt(len(wordlist))
		if err != nil {
			return "", err
		}
		w := wordlist[idx]
		if capitalize && len(w) > 0 {
			w = strings.ToUpper(w[:1]) + w[1:]
		}
		parts[i] = w
	}
	if includeNumber {
		n, err := randInt(90)
		if err != nil {
			return "", err
		}
		parts[len(parts)-1] = parts[len(parts)-1] + strconv.Itoa(n+10)
	}
	return strings.Join(parts, sep), nil
}

func pickByte(s string) (byte, error) {
	idx, err := randInt(len(s))
	if err != nil {
		return 0, err
	}
	return s[idx], nil
}

func randInt(max int) (int, error) {
	if max <= 0 {
		return 0, errors.New("invalid max")
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}

func strengthLabel(bits float64) string {
	switch {
	case bits >= 100:
		return "Extreme"
	case bits >= 72:
		return "Strong"
	case bits >= 50:
		return "Moderate"
	default:
		return "Weak"
	}
}
