#include <cstdint>
#include <iostream>
#include <vector>
#include <unordered_set>
#include <algorithm>
#include <iomanip>
#include "pq_array.hpp"
#include "packet.hpp"

using namespace std;

pq_array::pq_array (uint elements_per_queue, uint array_bits, uint c_bits, uint seed)
{
	this->seed = seed;
	this->c_bits = c_bits;
	this->array_bits = array_bits;
	this->queue_len = elements_per_queue;

	for (uint i = 0; i < (1U << array_bits); ++i)
	{
		this->array.push_back (std::make_shared <std::vector<pq_element>> (this->queue_len+1, 0));
	}
}

pq_array::~pq_array ()
{
}

std::unordered_map <uint32_t, pq_count_t> pq_array::get_map ()
{
	std::unordered_map <uint32_t, pq_count_t> data;

	for (size_t j = 0; j < (1U << this->array_bits); ++j)
	{
		for (size_t i = 0; i < this->queue_len; ++i)
		{
			uint32_t k = (this->array[j]->at(i).id << this->array_bits) | j;
			data[k] = this->array[j]->at(i).count & ((1UL<<c_bits)-1);
		}
	}

	return data;
}

std::pair<uint32_t, pq_count_t> pq_array::add (packet p,uint32_t hash, pq_count_t count)
{
	//std::cout<<"add"<<std::endl;
	cont_ins++;
	std::pair<uint32_t, pq_count_t> discarded (0,0);
	uint32_t array_idx = hash & ((1 << this->array_bits) - 1);
	//std::cout<<"array"<<array_idx<<std::endl;
	
	uint32_t int_id = (hash >> this->array_bits);// & ((1UL << (72-c_bits))-1);
	// if(hash==0xb32f4dfb){
	// 	cout<<"ENCONTRADOOOOOOO"<<std::endl;
	// 	cout<<count<<std::endl;
	// 	cout<<array_idx<<std::endl;
	// }
	// Overwrite
	//std::cout<<"add"<<std::endl;
	
	bool overwrite = false;
	//std::cout<<"add"<<std::endl;
	for (size_t i = 0; i < this->queue_len; ++i)
	{
		if (this->array[array_idx]->at(i).id == int_id)
		{
			// if(count<this->array[array_idx]->at(i).count){
			// 	cout<<"MENOR"<<std::endl;
			// 	cout<<count<<" "<<this->array[array_idx]->at(i).count<<std::endl;
			// }
			if(count>this->array[array_idx]->at(i).count){
				this->array[array_idx]->at(i).count = count;
			}
			
			overwrite = true;
		}
	}
	//std::cout<<"add"<<std::endl;
	if (!overwrite)
	{
		this->array[array_idx]->at(this->queue_len) = pq_element (p,int_id, count);
	}
	//if(hash==0xb32f4dfb){
	// 			cout<<"CONTADOR"<<std::endl;
	// 			cout<<count<<std::endl;
	// 			cout<<"FILA 507 2"<<std::endl;
	// 			for (size_t i = 0; i < this->queue_len; ++i)
	// 			{
	// 					cout<<this->array[array_idx]->at(i).count<<" ";
	// 			}
	// 			cout<<std::endl;
	// }

	sort (this->array[array_idx]->begin(), this->array[array_idx]->end(),
			std::greater<pq_element>());
	// if(array_idx==3120){
	// 	//if(count==0x27){
	// 		cout<<"encontrado 3120  "<<std::endl;
	// 		std::cout<<std::hex<<"count="<<count<<std::endl;
	// 		std::cout<<std::dec<<"cont="<<cont_ins<<std::endl;
	// 		std::cout<<std::hex<<int_id<<std::endl;
	// 		for(int i=0; i<6; i++)
	// 		{
	// 			std::cout<<std::hex<<array[array_idx]->at(i).id<< " "<< array[array_idx]->at(i).count<<" ";
	// 		}
	// 		cout<<std::endl;
	// 	//}
	// }
	discarded.first = (this->array[array_idx]->at(this->queue_len).id << this->array_bits) | array_idx;
	discarded.second = this->array[array_idx]->at(this->queue_len).count;

	this->array[array_idx]->at(this->queue_len).count = 0;
	this->array[array_idx]->at(this->queue_len).id = 0;
	//std::cout<<"add"<<std::endl;
	return discarded;
}

void pq_array::dump (std::ostream &out)
{
	out << "queue,slot,fingerprint,count,flow\n";
	for (size_t j = 0; j < (1U << this->array_bits); ++j)
	{
		for (size_t i = 0; i < this->queue_len; ++i)
		{
			const pq_element &e = this->array[j]->at(i);
			pq_count_t cnt = e.count & ((1UL<<c_bits)-1);
			out << std::dec << j << ',' << i << ',' << e.id << ',' << cnt << ',';
			if (cnt > 0)
			{
				const packet &p = e.c_id;
				out << std::hex << std::setfill('0') << std::setw(8) << p.protocol << std::setw(8) << p.dstIp
				    << std::setw(8) << p.srcIp << std::setw(8) << ((p.dstPort<<16)+p.srcPort) << std::dec;
			}
			out << '\n';
		}
	}
}

void pq_array::clear ()
{
	for (uint i = 0; i < (1U << this->array_bits); ++i)
	{
		std::fill(this->array[i]->begin(), this->array[i]->end(), 0);
	}
}

void pq_array::discard (uint32_t hash)
{
	uint32_t array_idx = hash & ((1 << this->array_bits) - 1);
	uint32_t int_id = (hash >> this->array_bits);// & ((1UL << (72-c_bits))-1);

	for (size_t i = 0; i < this->queue_len; ++i)
	{
		if (this->array[array_idx]->at(i).id == int_id)
		{
			this->array[array_idx]->at(i).count = 0;
			this->array[array_idx]->at(i).id = 0;
		}
	}
}



void pq_array::add (packet p, pq_count_t count)
{
	if (count < 0) return;
	// Hash
	uint32_t hash = p.hash(this->seed);
	this->add(p,hash, count);
}



std::vector <pq_count_t> pq_array::get_data ()
{
	std::vector <pq_count_t> data;
	int cont=0;
	for (auto & v: array)
	{	

		for (size_t i = 0; i < this->queue_len; ++i)
		{	
			
			data.push_back (v->at(i).count & ((1UL<<c_bits)-1) );
			//std::cout<<v->at(i).count<<" ";
		}
		cont++;
		//std::cout<<std::endl;
	}

	//if (verbose >= 2)
	//{
		for (size_t i = 0; i < data.size(); ++i)
		{
			//std::cout << i << " " << data[i] << "\n";
		}
	//}

	return data;
}

std::unordered_set <packet> pq_array::get_id ()
{
	std::unordered_set <packet> data;

	for (auto & v: array)
	{
		// for (auto & e: v) data.insert (e.c_id);
	}

	return data;
}

void ppq::add (packet id, pq_count_t count)
{
	array[id] = count;
}
std::vector <pq_count_t> ppq::get_data ()
{
	std::vector <pq_count_t> data;

	for (auto & v: array)
	{
		data.push_back (v.second);
	}

	sort (data.begin(), data.end(), std::greater<pq_count_t>());
	data.resize(queue_len);

	if (verbose >= 2)
	{
		for (size_t i = 0; i < data.size(); ++i)
		{
			std::cout << i << " " << data[i] << "\n";
		}
	}

	return data;
}


void ppq2::add (packet id, pq_count_t count)
{
	array[id] = count;
}
std::vector <pq_count_t> ppq2::get_data ()
{
	
	
	
	std::vector <pq_count_t> data2;
	for (auto & v: array)
	{
		
		data2.push_back(v.second);
	}

	
	sort (data2.begin(), data2.end(), std::greater<pq_count_t>());
	data2.resize(queue_len);

	if (verbose >= 2)
	{
		for (size_t i = 0; i < data2.size(); ++i)
		{
			std::cout << i << " " << data2[i] << "\n";
		}
	}

	return data2;
}

std::vector<std::pair<pq_count_t,packet>> ppq2::get_data_topK()
{
	auto comp = [](pair<pq_count_t,packet> a, pair
                   <pq_count_t,packet> b) {
          return a.first > b.first;
	};
	std::vector <std::pair<pq_count_t,packet>> data;
	std::vector <packet> topk;
	for (auto & v: array)
	{	
		//cout<<v.second<<std::endl;
		data.push_back (make_pair(v.second,v.first));
	}
	sort (data.begin(), data.end(), comp);
	//std::cout<<"data size="<<data.size()<<std::endl;
	data.resize(queue_len);
	//std::cout<<"data size="<<data.size()<<std::endl;
	for (size_t i = 0; i < data.size(); ++i)
	{
		//std::cout<<data[i].first<<std::endl;
		//cout<<"max"<<data[i].second.hash(1215069295)<<std::endl;
		topk.push_back(data[i].second);
	}
	

	return data;

	
}

std::vector <std::pair<pq_count_t,packet>> ppq::get_data_topK()
{
	auto comp = [](pair<pq_count_t,packet> a, pair
                   <pq_count_t,packet> b) {
          return a.first > b.first;
	};
	std::vector <std::pair<pq_count_t,packet>> data;
	std::vector <packet> topk;
	for (auto & v: array)
	{
		data.push_back (make_pair(v.second,v.first));
	}
	sort (data.begin(), data.end(), comp);
	std::cout<<"data size="<<data.size()<<std::endl;
	data.resize(queue_len);
	std::cout<<"data size="<<data.size()<<std::endl;

	for (size_t i = 0; i < data.size(); ++i)
	{
		topk.push_back(data[i].second);
	}

	return data;

}

std::vector <std::pair<pq_count_t,packet>> pq_array::get_data_topK()
{
	auto comp = [](pair<pq_count_t,packet> a, pair
                   <pq_count_t,packet> b) {
          return a.first > b.first;
	};
	std::vector <std::pair<pq_count_t,packet>> data;
	std::vector <packet> topk;
	int cont=0;
	for (auto & v: array)
	{
		//cout<<"pqa"<<std::endl;
		for (size_t i = 0; i < this->queue_len; ++i)
		{
			//std::cout<<std::hex << std::setw(5) << std::setfill('0')<<v->at(i).count<<" ";
			data.push_back (make_pair(v->at(i).count & ((1UL<<c_bits)-1), v->at(i).c_id));
		}
		cont++;
		//std::cout<<std::endl;
	}
	sort (data.begin(), data.end(), comp);
	data.resize(queue_len*(1<<array_bits));

	for (size_t i = 0; i < data.size(); ++i)
	{
		//cout<<"datai"<<data[i].second.srcIp<<std::endl;
		topk.push_back(data[i].second);
	}
	for (size_t i = 0; i < topk.size(); ++i)
	{
		std::cout<<i<<" "<<data[i].first<<std::endl;
		///cout<<"max2 "<<topk[i].srcIp<<" "<<topk[i].dstIp<<std::endl;
	}
	cout<<"topksize"<<topk.size()<<std::endl; 
	return data;
}


// ---------------------------------------------------------------------------------------------------------------
// Exact-counting mode (see pq_array.hpp)
// ---------------------------------------------------------------------------------------------------------------
pq_element *pq_array::find_entry (packet &p)
{
	uint32_t hash = p.hash(this->seed);
	uint32_t array_idx = hash & ((1U << this->array_bits) - 1);
	uint32_t int_id = hash >> this->array_bits;
	std::vector<pq_element> &q = *this->array[array_idx];
	for (size_t i = 0; i < this->queue_len; ++i)
		if (q[i].used && (this->match_key ? q[i].c_id == p : q[i].id == int_id))
			return &q[i];
	return nullptr;
}

bool pq_array::count_packet (packet p)
{
	pq_element *e = find_entry(p);
	if (e == nullptr) return false;
	e->count++;
	return true;
}

pq_count_t pq_array::query (packet p)
{
	pq_element *e = find_entry(p);
	return e == nullptr ? -1 : e->count;
}

bool pq_array::admit (packet p, pq_count_t est, bool allow_evict, Evicted &ev)
{
	ev = Evicted();
	uint32_t hash = p.hash(this->seed);
	uint32_t array_idx = hash & ((1U << this->array_bits) - 1);
	uint32_t int_id = hash >> this->array_bits;
	std::vector<pq_element> &q = *this->array[array_idx];
	int64_t slot = -1, mn = -1;
	for (size_t i = 0; i < this->queue_len; ++i)
	{
		if (!q[i].used) { slot = (int64_t) i; break; }  // first free way
		if (mn < 0 || q[i].count < q[mn].count) mn = (int64_t) i;
	}
	if (slot < 0)
	{
		if (!allow_evict || est <= q[mn].count) return false;
		ev.any = true;
		ev.c_id = q[mn].c_id;
		ev.count = q[mn].count;
		ev.base = q[mn].base;
		slot = mn;
	}
	q[slot] = pq_element(p, int_id, est);
	q[slot].used = true;
	q[slot].base = est;
	return true;
}
