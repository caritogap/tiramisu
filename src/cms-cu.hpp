// =====================================================================================================================
// cms-cu.hpp -- Count-Min sketch with Conservative Update (CU)
// =====================================================================================================================
//
// PURPOSE
//   Approximate per-flow packet counter. Used as the "feature sketch" by flowfeatures.cpp (offline feature generator)
//   and onlineefdt.cpp (online classifier), normally through the FeatSketch wrapper of feature_sketch.hpp, which
//   chooses between this class and the Tower CU sketch (TowerCuFlex).
//
// DATA STRUCTURE
//   d rows ("depth"), each with 2^w counters ("w" is the number of index BITS, not the number of counters).
//   Every counter is an int32_t (4 bytes), so the memory of the counters is
//       d * 2^w * 4 bytes            e.g. the default used by flowfeatures (w = 18, d = 8): 8 * 262144 * 4 = 8 MiB.
//   Each row is a separate heap vector held through a shared_ptr (see Clone() for why that matters).
//   Row i has its own hash seed seeds[i]; the counter of item x in row i is
//       matrix[i][ h_i(x) & (2^w - 1) ]       (h_i = packet::hash(seeds[i]) = murmurhash of the 5-tuple, 32 bits)
//   i.e. the LOW w bits of the 32-bit hash select the column.
//
// CONSERVATIVE UPDATE (CU)
//   Plain Count-Min adds 1 to the item's counter in every row. CU only raises the counters that are equal to the
//   current minimum m over the item's d counters (for a +1 update this is the same as setting every counter c to
//   max(c, m + 1)). Invariant (for +1 updates): every counter of the item is >= the item's true count, so the
//   estimate min_i(counter_i) never underestimates; and it overestimates less than plain Count-Min because counters
//   that are already above the minimum (inflated by other colliding flows) are not inflated further.
//
// FILE CONTENTS
//   CountCuSketch     : +1 CU insert, point query (min over rows), plus the methods added for this project:
//                       InsertSketchN (CU insert of n at once), Clone (deep copy, for snapshots), QueryRows (the d
//                       individual counters, used for the mean/var/max_c features).
//   CountCuSketchInc  : older variant whose insert adds an arbitrary increment "inc" (not used by flowfeatures.cpp /
//                       FeatSketch; it is referenced by elastic.hpp).
//
// RANDOMNESS / SEEDS
//   Both constructors call srand(10) and draw the d seeds with rand(), so EVERY instance built with the same d gets
//   the SAME seeds (deterministic, and a freshly built sketch is index-compatible with an older one -- needed when
//   flowfeatures -E replaces the sketch at each period, and when snapshots are compared with the live sketch).
//   Side effect: srand(10) resets the global rand() state of the whole program each time a sketch is constructed.
// =====================================================================================================================
#include <cstdint>
#include <iostream>
#include <map>
#include <vector>
#include <cmath>
#include <algorithm>
#include <queue>
#include <utility>
#include <string>
#include <iomanip>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits>
#include <cstddef>
#include <memory>
#include "packet.hpp"

using namespace std;

#ifndef COUNT_CU_SKETCH_H
#define COUNT_CU_SKETCH_H

// ---------------------------------------------------------------------------------------------------------------------
// CountCuSketch: Count-Min sketch, d rows x 2^w int32 counters, conservative update by +1 (or +n with InsertSketchN).
// ---------------------------------------------------------------------------------------------------------------------
class CountCuSketch {

private:
	// w = number of index bits (each row has 2^w counters); d = number of rows.
	size_t w, d;
	// matrix[i] = row i (2^w int32 counters). shared_ptr: the implicit copy constructor / assignment copy the
	// POINTERS, so a plain copy of a CountCuSketch shares its counters with the original (use Clone() for a deep copy).
	std::vector<std::shared_ptr<std::vector<int32_t>>> matrix;
	// Unused here (left over from a Count-Sketch variant that needs +-1 signs). Always empty.
	std::vector<int> sign_seeds;

public:
	// seeds[i] = hash seed of row i (values of rand() after srand(10), in [0, RAND_MAX]); passed to murmurhash
	// as a uint32 seed through packet::hash.
	std::vector<int> seeds;
	// Constructor: allocates d rows of (1 << w) counters, all 0, and draws the d row seeds.
	// Memory: d * 2^w * sizeof(int32_t) = d * 2^w * 4 bytes.
	// POSSIBLE ISSUE: (1 << w) is an int expression, so w >= 31 overflows (undefined behaviour); fine for the
	// values used (w = 18 by default).
	CountCuSketch(size_t w, size_t d): w(w), d(d)
	{
		//std::cout<<"inicializado"<<w<<d<<std::endl;
		// Fixed global seed => identical row seeds for every CountCuSketch with the same d (see file header).
		srand(10);
		for (size_t i = 0; i < d; ++i)
		{
			matrix.push_back (std::make_shared <std::vector<int32_t>> (1 << w, 0));
			seeds.push_back(rand());
		}
	}

	~CountCuSketch(){};

	// Conservative-update insertion of ONE occurrence (one packet) of item.
	// Returns the item's estimate AFTER the insertion (= old minimum + 1).
	// Step 1: find minval = min over rows of the item's counter (the current estimate).
	// Step 2: in every row, add 1 only to the counter that equals minval; counters already > minval are untouched.
	// After the update all of the item's counters are >= minval + 1, and at least one equals minval + 1, so the new
	// estimate is exactly minval + 1. Each row's hash is computed twice (once per loop); this only costs time.
	int64_t InsertSketch(packet item)
	{
		// Column in row 0: low w bits of the 32-bit hash.
		size_t p = item.hash (seeds[0]) & ((1 << w) - 1);
		int32_t minval = matrix[0]->at(p);

		// Minimum over rows 1..d-1 (inner p shadows the outer one on purpose).
		for (size_t i = 1; i < d; ++i)
		{
			size_t p = item.hash (seeds[i]) & ((1 << w) - 1);
			if (matrix[i]->at(p) < minval) minval = matrix[i]->at(p);
		}

		// Conservative update: s = 1 only for counters that equal the minimum.
		// The sum is formed in int64_t and stored back into int32_t; a counter can only overflow after
		// 2^31 - 1 increments (POSSIBLE ISSUE only for astronomically long traces; no saturation check here).
		for (size_t i = 0; i < d; ++i)
		{
			size_t p = item.hash (seeds[i]) & ((1 << w) - 1);
			int s = (matrix[i]->at(p) == minval) ? 1 : 0;
			int64_t value = matrix[i]->at(p) + s;
			matrix[i]->at(p) = value;
		}

		return minval + 1;
	}

	// Point query: the item's estimated count = minimum of its d counters. Never below the true count (CU
	// invariant); the excess comes from other flows hashed to the same counters in every row.
	// Does not modify the sketch (but is not declared const, because packet::hash is not const).
	int64_t QuerySketch(packet item)
	{
		size_t p = item.hash (seeds[0]) & ((1 << w) - 1);
		int32_t minval = matrix[0]->at(p);

		for (size_t i = 1; i < d; ++i)
		{
			size_t p = item.hash (seeds[i]) & ((1 << w) - 1);
			if (matrix[i]->at(p) < minval) minval = matrix[i]->at(p);
		}
		return minval;
	}

	// Conservative update adding n at once (e.g. a flow's count moved back from an exact table)
	// Formula: m = min_i counter_i(item); then every counter c_i of the item becomes max(c_i, m + n).
	// This is the exact generalisation of the +1 CU above (for n = 1 it gives the same result as InsertSketch) and
	// keeps the invariant "every counter >= true count" when the item's true count grows by n.
	// Edge cases: n = 0 -> nothing changes; n < 0 -> nothing changes either (no counter is < m + n <= m), i.e.
	// counts cannot be removed. POSSIBLE ISSUE (theoretical): minval + n is computed in int32_t and would overflow
	// if it exceeded 2^31 - 1. Returns nothing (unlike InsertSketch).
	void InsertSketchN(packet item, int32_t n)
	{
		// pos[i] = column of the item in row i (computed once and reused in the second loop).
		std::vector<size_t> pos(d);
		int32_t minval = std::numeric_limits<int32_t>::max();
		for (size_t i = 0; i < d; ++i)
		{
			pos[i] = item.hash (seeds[i]) & ((1 << w) - 1);
			minval = std::min(minval, matrix[i]->at(pos[i]));
		}
		// Raise every counter below m + n up to m + n.
		for (size_t i = 0; i < d; ++i)
			if (matrix[i]->at(pos[i]) < minval + n)
				matrix[i]->at(pos[i]) = minval + n;
	}

	// Independent copy of the sketch (the default copy shares the counter rows)
	// First the implicit copy constructor copies w, d, seeds and the shared_ptrs (rows still shared), then every
	// row pointer is replaced by a pointer to a fresh copy of that row, so later inserts into either sketch do not
	// affect the other. Used for the "previous" snapshot in flowfeatures -e and onlineefdt (FeatSketch::Clone()).
	// Cost: copies d * 2^w * 4 bytes.
	CountCuSketch Clone() const
	{
		CountCuSketch c(*this);
		for (auto &row : c.matrix)
			row = std::make_shared<std::vector<int32_t>>(*row);
		return c;
	}

	// Counter of every row for this item (QuerySketch returns their minimum)
	// Returns a vector of d values, values[i] = counter of the item in row i (in row order). Used for the "spread"
	// features: mean, var (population variance, divided by d) and max_c over these d values. For a CMS every row is
	// always included (there is no saturation concept here, unlike TowerCuFlex::QueryRows).
	std::vector<int64_t> QueryRows(packet item)
	{
		std::vector<int64_t> values(d);
		for (size_t i = 0; i < d; ++i)
		{
			size_t p = item.hash (seeds[i]) & ((1 << w) - 1);
			values[i] = matrix[i]->at(p);
		}
		return values;
	}
};

#endif // COUNT_CU_SKETCH_H

#ifndef COUNT_CU_INC_SKETCH_H
#define COUNT_CU_INC_SKETCH_H

// ---------------------------------------------------------------------------------------------------------------------
// CountCuSketchInc: same layout as CountCuSketch (d rows x 2^w int32 counters, same srand(10) seeds), but the insert
// adds a caller-given increment "inc" (e.g. bytes instead of packets). Not used by flowfeatures.cpp / FeatSketch.
// ---------------------------------------------------------------------------------------------------------------------
class CountCuSketchInc {

private:
	// w = index bits (2^w counters per row), d = rows.
	size_t w, d;
	// Rows of counters, shared through shared_ptr (a plain copy shares the counters; there is no Clone() here).
	std::vector<std::shared_ptr<std::vector<int32_t>>> matrix;
	// Unused (always empty).
	std::vector<int> sign_seeds;

public:
	// Row seeds: rand() after srand(10), identical to CountCuSketch's seeds for the same d.
	std::vector<int> seeds;
	// Allocates d rows of 2^w zero counters (d * 2^w * 4 bytes) and draws the seeds.
	CountCuSketchInc(size_t w, size_t d): w(w), d(d)
	{	
		//std::cout<<"inicializado"<<w<<d<<std::endl;
		srand(10);
		for (size_t i = 0; i < d; ++i)
		{
			matrix.push_back (std::make_shared <std::vector<int32_t>> (1 << w, 0));
			seeds.push_back(rand());
		}
	}

	~CountCuSketchInc(){};

	// Insert item with weight inc. Finds the minimum m of the item's counters, then adds inc ONLY to the counters
	// equal to m (s = 1), and returns m + inc (the item's estimate after the update).
	// POSSIBLE ISSUE: this is not the exact conservative update for inc > 1. A counter c with m < c < m + inc is not
	// raised, so after the update min_i counter_i can be c < m + inc, and since the item's true count may now be up
	// to m + inc, the estimate can UNDERESTIMATE; also the returned value m + inc may differ from a subsequent
	// QuerySketch. The exact CU would set every counter to max(c, m + inc) (as CountCuSketch::InsertSketchN does).
	// For inc = 1 it is exact. Not used by the feature pipeline.
	int64_t InsertSketch(packet item, int inc)
	{
		size_t p = item.hash (seeds[0]) & ((1 << w) - 1);
		int32_t minval = matrix[0]->at(p);

		for (size_t i = 1; i < d; ++i)
		{
			size_t p = item.hash (seeds[i]) & ((1 << w) - 1);
			if (matrix[i]->at(p) < minval) minval = matrix[i]->at(p);
		}

		for (size_t i = 0; i < d; ++i)
		{
			size_t p = item.hash (seeds[i]) & ((1 << w) - 1);
			int s = (matrix[i]->at(p) == minval) ? 1 : 0;
			int64_t value = matrix[i]->at(p) + s*inc;
			matrix[i]->at(p) = value;
		}

		return minval + inc;
	}

	// Point query: minimum of the item's d counters (same as CountCuSketch::QuerySketch).
	int64_t QuerySketch(packet item)
	{
		size_t p = item.hash (seeds[0]) & ((1 << w) - 1);
		int32_t minval = matrix[0]->at(p);

		for (size_t i = 1; i < d; ++i)
		{
			size_t p = item.hash (seeds[i]) & ((1 << w) - 1);
			if (matrix[i]->at(p) < minval) minval = matrix[i]->at(p);
		}
		return minval;
	}
};
#endif