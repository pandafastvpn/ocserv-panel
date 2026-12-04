package main

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

// TestMeasureCoarseWhitelist evaluates the whole-/8-first strategy: /8 blocks
// with tiny CN share are taken whole (1 route each), CN-heavy /8s contribute
// their complement pieces. Candidates fill a byte budget, largest first.
func TestMeasureCoarseWhitelist(t *testing.T) {
	f, err := os.Open("cn-measure.zone")
	if err != nil {
		t.Skip("no local zone file for measurement")
	}
	defer f.Close()
	var cidrs []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			cidrs = append(cidrs, line)
		}
	}
	cuts := make([]ipRange, 0, len(cidrs)+len(cnReservedCIDRs)+1)
	for _, c := range cidrs {
		if r, ok := cidrToRange(c); ok {
			cuts = append(cuts, r)
		}
	}
	for _, c := range cnReservedCIDRs {
		if r, ok := cidrToRange(c); ok {
			cuts = append(cuts, r)
		}
	}
	sort.Slice(cuts, func(i, j int) bool { return cuts[i].start < cuts[j].start })
	merged := mergeIPRanges(cuts)

	// CN-only ranges (no reserved) for /8 share computation.
	cnCuts := make([]ipRange, 0, len(cidrs))
	for _, c := range cidrs {
		if r, ok := cidrToRange(c); ok {
			cnCuts = append(cnCuts, r)
		}
	}
	sort.Slice(cnCuts, func(i, j int) bool { return cnCuts[i].start < cnCuts[j].start })
	cnMerged := mergeIPRanges(cnCuts)
	cnTotal := uint64(0)
	for _, r := range cnMerged {
		cnTotal += uint64(r.end) - uint64(r.start) + 1
	}

	type cand struct {
		cidr  string
		start uint32
		pref  int
		space uint64 // foreign (non-CN) space covered
	}
	var cands []cand
	var foreignTotal uint64
	for octet := 0; octet < 256; octet++ {
		base := uint32(octet) << 24
		octRange := ipRange{base, base | 0x00FFFFFF}
		// CN space inside this /8
		var cnIn uint64
		for _, r := range cnMerged {
			if r.end < octRange.start {
				continue
			}
			if r.start > octRange.end {
				break
			}
			s, e := r.start, r.end
			if s < octRange.start {
				s = octRange.start
			}
			if e > octRange.end {
				e = octRange.end
			}
			cnIn += uint64(e) - uint64(s) + 1
		}
		octSpace := uint64(1 << 24)
		foreign := octSpace - cnIn
		foreignTotal += foreign
		// is this /8 fully inside the whitelist complement (no reserved cut)?
		reservedIn := uint64(0)
		for _, r := range merged {
			if r.end < octRange.start {
				continue
			}
			if r.start > octRange.end {
				break
			}
			s, e := r.start, r.end
			if s < octRange.start {
				s = octRange.start
			}
			if e > octRange.end {
				e = octRange.end
			}
			reservedIn += uint64(e) - uint64(s) + 1
		}
		if reservedIn == 0 {
			if cnIn == 0 {
				cands = append(cands, cand{fmt.Sprintf("%d.0.0.0/8", octet), base, 8, foreign})
			} else if float64(cnIn)/float64(octSpace) < 0.03 {
				// whole /8, accepting a little CN traffic through the tunnel
				cands = append(cands, cand{fmt.Sprintf("%d.0.0.0/8", octet), base, 8, foreign})
			} else {
				// CN-heavy /8: complement pieces within it
				_ = merged // pieces computed below from complement of full cuts
			}
		}
	}
	// pieces for CN-heavy /8s come from the global complement
	full := rangesToCIDRs(complementRanges(merged))
	for _, c := range full {
		r, _ := cidrToRange(c)
		octet := r.start >> 24
		base := octet << 24
		octRange := ipRange{base, base | 0x00FFFFFF}
		var cnIn uint64
		for _, rr := range cnMerged {
			if rr.end < octRange.start {
				continue
			}
			if rr.start > octRange.end {
				break
			}
			s, e := rr.start, rr.end
			if s < octRange.start {
				s = octRange.start
			}
			if e > octRange.end {
				e = octRange.end
			}
			cnIn += uint64(e) - uint64(s) + 1
		}
		if float64(cnIn)/float64(1<<24) >= 0.03 {
			pref := 32
			if i := strings.LastIndexByte(c, '/'); i >= 0 {
				fmt.Sscanf(c[i+1:], "%d", &pref)
			}
			// foreign space covered by this piece (CN part excluded)
			var pieceSpace uint64
			for _, rr := range cnMerged {
				if rr.end < r.start {
					continue
				}
				if rr.start > r.end {
					break
				}
				s, e := rr.start, rr.end
				if s < r.start {
					s = r.start
				}
				if e > r.end {
					e = r.end
				}
				pieceSpace += uint64(e) - uint64(s) + 1
			}
			fk := uint64(1) << uint(32-pref)
			cands = append(cands, cand{c, r.start, pref, fk - pieceSpace})
		}
	}

	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].pref != cands[j].pref {
			return cands[i].pref < cands[j].pref
		}
		return cands[i].start < cands[j].start
	})

	for _, budget := range []int{3800, 4300, 5000} {
		var bytes, kept, keptSpace uint64
		for _, e := range cands {
			b := uint64(len("X-CSTP-Split-Include: ") + len(e.cidr) + 2)
			if bytes+b > uint64(budget) {
				break
			}
			bytes += b
			kept++
			keptSpace += e.space
		}
		t.Logf("budget %5d B: %4d routes, foreign coverage %.2f%%", budget, kept, 100*float64(keptSpace)/float64(foreignTotal))
	}

	// landmark check at 4300
	var bytes int
	keptMap := map[string]bool{}
	keptList := []string{}
	for _, e := range cands {
		b := len("X-CSTP-Split-Include: ") + len(e.cidr) + 2
		if bytes+b > 4300 {
			break
		}
		bytes += b
		keptMap[e.cidr] = true
		keptList = append(keptList, e.cidr)
	}
	t.Logf("total CN space: %.1fM addrs, foreign: %.1fM, cands: %d", float64(cnTotal)/1e6, float64(foreignTotal)/1e6, len(cands))
	t.Logf("kept %d routes using %d bytes; last: %s", len(keptList), bytes, keptList[len(keptList)-1])
	landmarks := []string{"8.0.0.0/8", "8.0.0.0/9", "34.0.0.0/8", "34.0.0.0/9", "142.0.0.0/8", "142.0.0.0/9", "104.0.0.0/8", "52.0.0.0/8", "20.0.0.0/8", "157.0.0.0/8", "199.0.0.0/8", "208.0.0.0/8", "149.0.0.0/8", "216.0.0.0/7", "172.128.0.0/9"}
	for _, lm := range landmarks {
		status := "KEPT"
		if !keptMap[lm] {
			status = "dropped"
		}
		t.Logf("  %-16s %s", lm, status)
	}
}
