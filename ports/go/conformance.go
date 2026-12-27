// sf-consentsync — Go port: LWW wins + fail-closed effective + signed audit chain.
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

func hmacHex(kHex, m string) string {
	k, _ := hex.DecodeString(kHex)
	h := hmac.New(sha256.New, k)
	h.Write([]byte(m))
	return hex.EncodeToString(h.Sum(nil))
}
func sha256Hex(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func b(s string) bool           { return s == "True" }

func wins(aLam int, aOrg, aHash string, bLam int, bOrg, bHash string) string {
	if aLam != bLam {
		if aLam > bLam {
			return "A"
		}
		return "B"
	}
	if aOrg != bOrg {
		if aOrg > bOrg {
			return "A"
		}
		return "B"
	}
	if aHash >= bHash {
		return "A"
	}
	return "B"
}
func effective(present, revoked bool, level int, expires, now float64, required int) (string, string, int) {
	if !present {
		return "0", "unknown", 0
	}
	if revoked {
		return "0", "revoked", 0
	}
	if expires != 0 && now >= expires {
		return "0", "expired", 0
	}
	if level < required {
		return "0", "insufficient_level", level
	}
	return "1", "granted", level
}

func main() {
	dir, _ := os.Getwd()
	fh, err := os.Open(filepath.Join(dir, "..", "conformance", "vectors.tsv"))
	if err != nil {
		fmt.Println(err)
		os.Exit(2)
	}
	defer fh.Close()
	pass, fail := 0, 0
	prev := genesis
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	atoi := func(s string) int { n, _ := strconv.Atoi(s); return n }
	atof := func(s string) float64 { v, _ := strconv.ParseFloat(s, 64); return v }
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		switch f[0] {
		case "WINS":
			if wins(atoi(f[1]), f[2], f[3], atoi(f[4]), f[5], f[6]) == f[8] {
				pass++
			} else {
				fail++
				fmt.Println("WINS FAIL")
			}
		case "EFFECTIVE":
			ok, reason, lvl := effective(b(f[1]), b(f[2]), atoi(f[3]), atof(f[4]), atof(f[5]), atoi(f[6]))
			if ok == f[8] && reason == f[9] && strconv.Itoa(lvl) == f[10] {
				pass++
			} else {
				fail++
				fmt.Printf("EFFECTIVE FAIL want=%s/%s/%s got=%s/%s/%d\n", f[8], f[9], f[10], ok, reason, lvl)
			}
		case "AUDIT":
			sig := hmacHex(f[1], f[2])
			hash := sha256Hex(prev + sig)
			if sig == f[4] && hash == f[5] {
				pass++
			} else {
				fail++
				fmt.Println("AUDIT FAIL")
			}
			prev = hash
		}
	}
	fmt.Printf("go: %d passed, %d failed\n", pass, fail)
	if fail > 0 {
		os.Exit(1)
	}
}
