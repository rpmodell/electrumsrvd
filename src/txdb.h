/*
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 * 
 * * Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 * * Redistributions in binary form must reproduce the above
 *   copyright notice, this list of conditions and the following disclaimer
 *   in the documentation and/or other materials provided with the
 *   distribution.
 * * Neither the name of the  nor the names of its
 *   contributors may be used to endorse or promote products derived from
 *   this software without specific prior written permission.
 * 
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 * 
 */

#ifndef __TXDB_H__
#define __TXDB_H__

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>

#include <pthread.h>

#include <leveldb/c.h>

#include "util.h"
#include "bitcoin_common.h"
#include "hashes_vec.h"

#define TXDB_UNSPENT 0x00000001
#define TXDB_SPENT   0x00000002

typedef struct {
    int64_t value;
    uint8_t txid_prefix[8];
    uint8_t txhash[32];
    uint32_t height; //confirmed height
    uint16_t tx_index;
    uint16_t tx_pos;
} Utxo;

typedef struct {
    uint8_t txhash[32];
    uint32_t height;

    uint16_t tx_index;
} HistoryItem;

struct dbi {
	leveldb_t *db;
	leveldb_options_t *opts;
	leveldb_readoptions_t *ropts;
    leveldb_writeoptions_t *wopts;
	leveldb_filterpolicy_t *filtpol;
};

typedef struct {
    char db_dir[512];
    long current_height;
    pthread_mutex_t mutex;
    leveldb_env_t *db_env;
    struct dbi headers_ptr;
    struct dbi txins_ptr; // key txindex (outpoint hash prefix) hash first 8 bytes, value height
    struct dbi txouts_ptr; // key outpoint first 8 bytes, value utxo_dbt
    struct {
        size_t offset;
        FILE *index_fp;
        FILE *data_fp;
        size_t cache_max;
        size_t cache_capacity;
        size_t cache_sz;
        struct {
            uint8_t hash[32];
            uint32_t seen;
            uint32_t height;
            uint16_t tx_index;
        } *cache;
   } hashesdb;
} TXDB;

/**
 * Opens and initializes a database.
 *
 * @param dbptr Pointer to a TXDB structure that will hold the database handle.
 * @param db_dir Directory path where the database files are located.
 * @param cache_size Database cache size.
 * @param start_height The starting block height for processing transactions.
 * @return 0 on success, non-zero error code on failure.
 */
int txdb_open(TXDB *dbptr, const char *db_dir, unsigned int cache_size, long start_height);

/**
 * Closes the database.
 *
 * @param dbptr Pointer to a TXDB structure that will hold the database handle.
 * @return 0 on success, non-zero error code on failure.
 */
int txdb_close(TXDB *dbptr);

/**
 * Triggers a compaction of the database.
 *
 * @param dbptr Pointer to a TXDB structure that will hold the database handle.
 * @return 0 on success, non-zero error code on failure.
 */
int txdb_compact(TXDB *dbptr);

/**
 * Flushes the db to disk.
 *
 * @param dbptr Pointer to a TXDB structure that will hold the database handle.
 * @return 0 on success, non-zero error code on failure.
 */
size_t txdb_flush(TXDB *dbptr);

/**
 * Walk through all the utxos with a specific scripthash in the database and
 * returns a list of them.
 *
 * @param dbptr Pointer to a TXDB structure that will hold the database handle.
 * @param scripthash Pointer to the scripthash used to filter the utxos.
 * @param utxosp double pointer to the output. This function will automatically allocate memory,
 *          is caller responsability to free the memory.
 * @param mode addidtional filtering rule for the utxo, default is 0 no filter,
 *          TXDB_UNSPENT only unspent outputs,
 *          TXDB_SPENT only spent outputs
 * @return 0 if no utxos found, otherwise the size of the utxos found.
 */
size_t txdb_lookup_utxos(TXDB *dbptr, const uint8_t *scripthash, Utxo **utxosp, int mode);

/**
 * Walk through all the utxos with a specific scripthash in the database, retrieves
 * all the inputs that were using these utxos, store the result in a list of (txhash, heght)
 * tuple.
 * Returns the sorted list in the blockchain order;
 *
 * @param dbptr Pointer to a TXDB structure that will hold the database handle.
 * @param scripthash Pointer to the scripthash used to filter the utxos.
 * @param historyp double pointer to the output. This function will automatically allocate memory,
 *          is caller responsability to free the memory.
 * @param limit the size limit of the output
 * @return 0 if no utxos found, otherwise the size of the utxos found.
 */
size_t txdb_history(TXDB *dbptr, uint8_t *scripthash, HistoryItem **historyp, size_t limit);

/**
 * Returns a vector containing all the transaction hashes of a block at a specific heght.
 *
 * @param dbptr Pointer to a TXDB structure that will hold the database handle.
 * @param hashes pointer to the output HashesVec, the hashes vec is expected already initialized,
 *               the hashes will be appended to the tail of the vec.
 * @param height block height.
 * @return 0 on success, non-zero error code on failure.
 */
int txdb_lookup_txhashes_at_height(TXDB *dbptr, HashesVec *hashes, uint32_t height);
int txdb_store_block_header(TXDB *dbptr, const uint8_t *data, uint32_t height);
int txdb_get_block_header(TXDB *dbptr, uint8_t *data, uint32_t height);
// int txdb_store_txs(TXDB *dbptr, BtcTx *txs, size_t txs_sz, uint32_t height);
int txdb_bulk_store_txs(TXDB *dbptr, BtcTx *txs, size_t txs_sz, uint32_t height);

#endif
