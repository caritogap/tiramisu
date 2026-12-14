// See src/bitmatcher_wrap.h. Build: g++ -O3 -std=c++17 -w -c src/bitmatcher_wrap.cpp \
//   -Iext/bitmatcher/variants
#include "BitMatcher.h"  // ext/bitmatcher/variants: the authors' header with 2 fixes + modes 1-2 (see bitmatcher_wrap.h)
#include "bitmatcher_wrap.h"
void *bm_create(size_t bytes, size_t *bucket_num, int mode) { const uint b = (uint) (bytes / 16); if (bucket_num) *bucket_num = b; return new BitMatcher(b, mode); }
void bm_insert(void *bm, const char *key13) { ((BitMatcher *) bm)->Insert(key13); }
double bm_query(void *bm, const char *key13) { return ((BitMatcher *) bm)->Query(key13); }
double bm_ratio(void *bm) { return ((BitMatcher *) bm)->Ratio(); }
