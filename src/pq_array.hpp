#include <cstdint>
#include <iostream>
#include <sys/types.h>
#include <unordered_map>
#include <vector>
#include <memory>
#include <unordered_set>
#include <algorithm>
#include "packet.hpp"
#include "common.hpp"

#ifndef PQ_ARRAY
#define PQ_ARRAY

class ppq {
private:
	std::unordered_map<packet, pq_count_t> array;
	uint queue_len;
public:
	ppq (uint elements_per_queue, uint array_bits, uint c_bits, uint seed): queue_len(elements_per_queue*(1<<array_bits)) {std::cout<<"ppq queue_len="<<(elements_per_queue*(1<<array_bits))<<std::endl;}
	~ppq (){}
	void add (packet id, pq_count_t count);
	std::vector <pq_count_t> get_data ();
	std::vector <std::pair<pq_count_t,packet>> get_data_topK ();
	void clear() {array.clear();}
};

class ppq2 {
private:
	std::unordered_map<packet, pq_count_t> array;
	uint queue_len;
public:
	ppq2 (uint elements_per_queue, uint array_bits, uint c_bits, uint seed): queue_len(elements_per_queue*(1<<array_bits)) {}
	~ppq2 (){}
	void add (packet id, pq_count_t count);
	std::vector <pq_count_t> get_data ();
	std::vector <std::pair<pq_count_t,packet>> get_data_topK ();
	void clear() {array.clear();}
};


class pq_element {
public:
	packet c_id;
	uint32_t id;
	pq_count_t count;
	double ts;
	// Exact-counting mode only (count_packet / admit): the way is occupied, and the count it started with.
	bool used = false;
	pq_count_t base = 0;
	pq_element (int a)
	{
		std::function<uint32_t (uint32_t *, uint32_t, uint32_t)> h_func;
		c_id=packet(0,0,0,0,0,h_func);
		id = 0;
		count = 0;
	}
	pq_element (packet c_id, uint32_t id, pq_count_t count) :c_id(c_id), id (id), count (count) {};
	pq_element (uint32_t id, pq_count_t count, double ts = 0) : id (id), count (count), ts(ts) {};
	friend bool operator> (const pq_element& o1, const pq_element& o2)
	{
		return o1.count > o2.count;
	}
};

class pq_array
{
private:

	uint32_t seed;
	uint array_bits;
	uint c_bits;
	uint queue_len;
	std::vector<std::shared_ptr<std::vector<pq_element>>> array;
public:
	pq_array (uint elements_per_queue, uint array_bits, uint c_bits, uint seed);
	~pq_array ();
	int cont_ins=0;
	std::pair<uint32_t, pq_count_t> add (packet c_id,uint32_t hash, pq_count_t count);
	void add (packet id, pq_count_t count);
	void discard (uint32_t hash);
	std::vector <pq_count_t> get_data ();
	std::unordered_set <packet> get_id ();
	std::vector <std::pair<pq_count_t,packet>> get_data_topK ();
	std::unordered_map <uint32_t, pq_count_t> get_map ();
	// Writes every slot of every queue as CSV: queue,slot,fingerprint,count,flow (slot 0 = largest count;
	// empty slots have count 0 and an empty flow; flow in the hex format of generatetestfilestower's _srcs.txt)
	void dump (std::ostream &out);
	void clear();

	// ---------------------------------------------------------------------------------------------------------
	// Exact-counting mode (thresholdhh). Separate from add() above, which keeps max(count) per fingerprint and
	// re-sorts the queue: do not mix the two on one object.
	// A flow's queue = hash & (2^array_bits - 1) and its fingerprint = hash >> array_bits, hash = p.hash(seed)
	// (the same scheme as add()). An entry matches a packet on the full flow key (match_key = true, default) or
	// on the fingerprint only (match_key = false: flows with the same queue and fingerprint share an entry).
	//   count_packet(p): if an entry of p's queue matches, count += 1 and return true (the packet stays out of
	//                    the sketch); else false.
	//   query(p)       : the matching entry's count, or -1.
	//   admit(p, est, allow_evict, ev): take a free way of p's queue with count = base = est; else, if
	//                    allow_evict and est > the smallest count in THAT queue, evict the smallest (lowest way on
	//                    ties; returned in ev, with its stored key for the write-back) and take its way; else
	//                    return false. The caller writes ev back to the sketch.
	// ---------------------------------------------------------------------------------------------------------
	bool match_key = true;
	struct Evicted { bool any = false; packet c_id; pq_count_t count = 0, base = 0; };
	bool count_packet (packet p);
	pq_count_t query (packet p);
	bool admit (packet p, pq_count_t est, bool allow_evict, Evicted &ev);
	size_t queues () const { return (size_t) 1 << array_bits; }
	size_t ways () const { return queue_len; }
private:
	pq_element *find_entry (packet &p);
};

#endif // PQ_ARRAY
