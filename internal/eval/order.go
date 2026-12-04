package eval

import (
	"cmp"
	"iter"
	"slices"
)

// Sort, SortOrdered and Sorted sort a slice in place, stably, with one
// compiled body for every element type, for this package and every package
// above it.
//
// slices.SortFunc, slices.SortStableFunc, slices.Sort and slices.Sorted are
// compiled again for each element type they are given, and TinyGo builds
// the WebAssembly engine with every one of them written out. Here the sort
// is written once, over two functions that compare and swap by index, and
// each element type adds only the two small closures that index its slice:
// the engine's own sorts moved here took 30,729 bytes off the WebAssembly
// module, 10,555 once compressed with brotli, against a budget of 400,000
// compressed. The closures do not outlive the call, so the native build
// keeps them on the stack and a sort allocates nothing.
//
// The sort is stable: elements that compare equal keep their order. That
// is what slices.SortStableFunc promises, and where slices.SortFunc was
// given an order under which no two different elements compare equal, or
// only elements alike in every field, a stable sort and slices.SortFunc
// order a slice alike, there being one sorted order. A slice of at most
// sortRun elements is sorted by insertion, comparing and swapping exactly
// as slices.SortFunc does. Where two different elements can compare equal,
// keep slices.SortFunc.
func Sort[E any](s []E, compare func(a, b E) int) {
	sortStable(len(s), func(i, j int) bool { return compare(s[i], s[j]) < 0 }, func(i, j int) { s[i], s[j] = s[j], s[i] })
}

// SortOrdered sorts s in ascending order, as slices.Sort does, stably.
func SortOrdered[E cmp.Ordered](s []E) {
	sortStable(len(s), func(i, j int) bool { return cmp.Less(s[i], s[j]) }, func(i, j int) { s[i], s[j] = s[j], s[i] })
}

// Sorted collects the values of seq into a new slice and sorts it, as
// slices.Sorted does.
func Sorted[E cmp.Ordered](seq iter.Seq[E]) []E {
	s := slices.Collect(seq)
	SortOrdered(s)
	return s
}

// sortRun is the length of the stretches sorted by insertion before they
// are merged: the length up to which slices.SortFunc sorts by insertion too.
const sortRun = 12

// sortStable sorts the n elements less and swap index, stably: stretches of
// sortRun elements sorted by insertion, then merged in place in rounds of
// doubling width. less(i, j) reports whether element i goes strictly before
// element j.
func sortStable(n int, less func(i, j int) bool, swap func(i, j int)) {
	a := 0
	for ; a+sortRun < n; a += sortRun {
		sortInsert(a, a+sortRun, less, swap)
	}
	sortInsert(a, n, less, swap)
	for width := sortRun; width < n; width *= 2 {
		for a = 0; a+2*width <= n; a += 2 * width {
			sortMerge(a, a+width, a+2*width, less, swap)
		}
		if m := a + width; m < n {
			sortMerge(a, m, n, less, swap)
		}
	}
}

// sortInsert sorts [a, b) by insertion: each element moves left past every
// element it goes strictly before, so equal elements keep their order.
func sortInsert(a, b int, less func(i, j int) bool, swap func(i, j int)) {
	for i := a + 1; i < b; i++ {
		for j := i; j > a && less(j, j-1); j-- {
			swap(j, j-1)
		}
	}
}

// sortMerge merges the sorted [a, m) and [m, b) into a sorted [a, b), in
// place and stably, by the SymMerge of Kim and Kutzner ("Stable Minimum
// Storage Merging by Symmetric Comparisons", 2004): it finds the cut that
// splits both halves so that, the middle two pieces exchanged, every
// element left of the centre goes before or with every element right of
// it, rotates, and merges each side. Both halves must be non-empty
// (a < m < b); every caller checks this before calling.
func sortMerge(a, m, b int, less func(i, j int) bool, swap func(i, j int)) {
	if m-a == 1 {
		// one element on the left: it goes before the first element on the
		// right it does not come after
		lo, hi := m, b
		for lo < hi {
			c := int(uint(lo+hi) >> 1)
			if less(c, a) {
				lo = c + 1
			} else {
				hi = c
			}
		}
		for k := a; k < lo-1; k++ {
			swap(k, k+1)
		}
		return
	}
	if b-m == 1 {
		// one element on the right: it goes after the last element on the
		// left it does not go before
		lo, hi := a, m
		for lo < hi {
			c := int(uint(lo+hi) >> 1)
			if !less(m, c) {
				lo = c + 1
			} else {
				hi = c
			}
		}
		for k := m; k > lo; k-- {
			swap(k, k-1)
		}
		return
	}
	mid := int(uint(a+b) >> 1)
	sum := mid + m
	var lo, hi int
	if m > mid {
		lo, hi = sum-b, mid
	} else {
		lo, hi = a, m
	}
	last := sum - 1
	for lo < hi {
		c := int(uint(lo+hi) >> 1)
		if !less(last-c, c) {
			lo = c + 1
		} else {
			hi = c
		}
	}
	end := sum - lo
	if lo < m && m < end {
		sortRotate(lo, m, end, swap)
	}
	if a < lo && lo < mid {
		sortMerge(a, lo, mid, less, swap)
	}
	if mid < end && end < b {
		sortMerge(mid, end, b, less, swap)
	}
}

// sortRotate exchanges [a, m) and [m, b) by three reversals.
func sortRotate(a, m, b int, swap func(i, j int)) {
	sortReverse(a, m, swap)
	sortReverse(m, b, swap)
	sortReverse(a, b, swap)
}

func sortReverse(a, b int, swap func(i, j int)) {
	for i, j := a, b-1; i < j; i, j = i+1, j-1 {
		swap(i, j)
	}
}
