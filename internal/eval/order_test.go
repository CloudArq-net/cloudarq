package eval

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"testing"
)

type sortPair struct {
	key  int
	seen int
}

// values is a fixed stream of numbers below bound, from a linear
// congruential generator, so that every run sorts the same slices.
func sortValues(seed uint64, n, bound int) []int {
	out := make([]int, n)
	for i := range out {
		seed = seed*6364136223846793005 + 1442695040888963407
		out[i] = int(seed>>33) % bound
	}
	return out
}

// lengths are every length up to past four rounds of merging, then lengths
// that leave a last stretch of every kind.
func sortLengths() []int {
	var out []int
	for n := 0; n <= 400; n++ {
		out = append(out, n)
	}
	return append(out, 639, 640, 641, 1000, 1279, 1280, 1281, 4099)
}

// Equal keys keep their order, and the order is slices.SortStableFunc's,
// with few keys, many, and as many as elements; already sorted, reversed
// and shuffled.
func TestSortIsSortStableFunc(t *testing.T) {
	byKey := func(a, b sortPair) int { return cmp.Compare(a.key, b.key) }
	for _, n := range sortLengths() {
		for _, bound := range []int{1, 3, 17, n + 1} {
			keys := sortValues(uint64(n*31+bound), n, bound)
			for _, shape := range []string{"shuffled", "sorted", "reversed"} {
				switch shape {
				case "sorted":
					slices.Sort(keys)
				case "reversed":
					slices.Sort(keys)
					slices.Reverse(keys)
				}
				got := make([]sortPair, n)
				for i, k := range keys {
					got[i] = sortPair{k, i}
				}
				want := slices.Clone(got)
				slices.SortStableFunc(want, byKey)
				Sort(got, byKey)
				if !slices.Equal(got, want) {
					t.Fatalf("%d elements, %d keys, %s: Sort ordered them otherwise than slices.SortStableFunc", n, bound, shape)
				}
			}
		}
	}
}

// Under an order where no two different elements compare equal, Sort and
// SortOrdered order a slice as slices.SortFunc and slices.Sort do.
func TestSortOrderedIsSort(t *testing.T) {
	for _, n := range sortLengths() {
		ints := sortValues(uint64(n), n, 1<<30)
		strs := make([]string, n)
		for i, v := range ints {
			strs[i] = strconv.Itoa(v % (n/2 + 1))
		}
		wantInts, wantStrs := slices.Clone(ints), slices.Clone(strs)
		slices.Sort(wantInts)
		slices.Sort(wantStrs)
		SortOrdered(ints)
		SortOrdered(strs)
		if !slices.Equal(ints, wantInts) || !slices.Equal(strs, wantStrs) {
			t.Fatalf("%d elements: SortOrdered ordered them otherwise than slices.Sort", n)
		}
		byFunc := sortValues(uint64(n), n, 1<<30)
		Sort(byFunc, cmp.Compare[int])
		if !slices.Equal(byFunc, wantInts) {
			t.Fatalf("%d elements: Sort ordered them otherwise than slices.SortFunc", n)
		}
	}
}

func TestSortedIsSlicesSorted(t *testing.T) {
	m := map[string]bool{}
	for _, v := range sortValues(7, 500, 300) {
		m[strconv.Itoa(v)] = true
	}
	if got, want := Sorted(maps.Keys(m)), slices.Sorted(maps.Keys(m)); !slices.Equal(got, want) {
		t.Fatalf("Sorted gave %v, slices.Sorted %v", got, want)
	}
}

// A sort allocates nothing: the closures that index the slice stay on the
// stack, as slices.SortFunc's comparison does.
func TestSortAllocatesNothing(t *testing.T) {
	keys := sortValues(1, 1000, 50)
	s := make([]sortPair, len(keys))
	byKey := func(a, b sortPair) int { return cmp.Compare(a.key, b.key) }
	if n := testing.AllocsPerRun(20, func() {
		for i, k := range keys {
			s[i] = sortPair{k, i}
		}
		Sort(s, byKey)
	}); n != 0 {
		t.Errorf("Sort allocated %v times a sort", n)
	}
	ints := slices.Clone(keys)
	if n := testing.AllocsPerRun(20, func() {
		copy(ints, keys)
		SortOrdered(ints)
	}); n != 0 {
		t.Errorf("SortOrdered allocated %v times a sort", n)
	}
}
