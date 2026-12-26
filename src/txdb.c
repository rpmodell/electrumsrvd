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

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <endian.h>
#include <limits.h>
#include <fcntl.h>
#include <string.h>
#include <assert.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/param.h>
#include <unistd.h>

#include "logging.h"

#include "txdb.h"

#define HEIGHT_ITER_START 1

#define DB_MAX_FILE_SIZE (16*1024*1024) //16mb
#define DB_DEFAULT_BLK_SIZE (8*1024) //4kb

#define TXDB_LOCK(DB) pthread_mutex_lock(&((DB)->mutex))
#define TXDB_UNLOCK(DB) pthread_mutex_unlock(&((DB)->mutex))

#define HASHES_INDEX_SEEK(H) (H * sizeof(struct tx_offset))

#define HEADERS_DB_FILE_NAME "headers.db"
#define TXHASHES_DB_FILE_NAME "txhashes.db"
#define TXINS_DB_FILE_NAME "txins.db"
#define TXOUTS_DB_FILE_NAME "txouts.db"
#define STATUS_FILE_NAME "status" //rename to dbstat


/*
 * Electrumsrvd Database (TXDB) Structure Description
 * 
 * headers.db
 *   - Key: height (4 bytes)
 *   - Data: block_header (80 bytes)
 *     This database stores block headers, where the key is the block height.
 *     Each entry contains the full block header data, allowing quick access to block information by its height.
 * 
 * txhashes.db
 *   - Key: height (4 bytes) + tx_index (2 bytes, big endian)
 *   - Data: txid (32 bytes)
 *     This database maps a transaction's height and index to its transaction ID (txid).
 *     The key is a combination of the block height and the transaction index within that block, 
 *     facilitating the lookup of a txid based on its position in the blockchain.
 * 
 * txins.db
 *   - Key: prevout_hash_prefix (8 bytes) + prev_out_index (2 bytes)
 *   - Data: height (8 bytes) + tx_index (2 bytes)
 *     This database is used to lookup transaction inputs by the prefix of the previous output hash.
 *     The data includes the block height, transaction index, and the previous output index, providing
 *     details about the source of a transaction input.
 * 
 * txouts.db
 *   - Key: scripthash_prefix (8 bytes) + height (4 bytes)
 *   - Data: value (8 bytes) + tx_index (2 bytes) + tx_pos (2 bytes)
 *     This database maps transaction outputs by a composite key that includes the scripthash prefix.
 *     The data includes the txid prefix, value, height, transaction index, and position, allowing for efficient 
 *     lookup of specific transaction outputs based on the scripthash.
 */

PACKED_STRUCT utxo_key {
	uint8_t scripthash_prefix[8];
	uint32_t height; //<<--- height at which utxo is located used to fetch txhash from db easily
};

PACKED_STRUCT utxo_dbt {
    int64_t value; // the amount
    uint16_t tx_index; // the index of the tx in which holds this output is in the block
    uint16_t tx_pos; // the output position in the transaction outputs vec
};

PACKED_STRUCT txin_key {
	uint8_t txid_prefix[8];
	uint16_t prev_out_index; // the index of the vout used in input
};

PACKED_STRUCT txin_dbt {
    uint32_t height; //<<--- height at which vin is located used to fetch txhash from db easily
    uint16_t tx_index; // the index of the tx in which holds this input is in the block
};

PACKED_STRUCT tx_offset {
    uint64_t offset; //<<--- height at which vin is located used to fetch txhash from db easily
    uint16_t tx_count; // the index of the tx in which holds this input is in the block
};

static int db_init_open(leveldb_env_t *env, struct dbi *db, const char *db_dir, const char *db_name, int compr, size_t blksz, ssize_t cache_buf_size)
{
	/* Create and initialize LevelDB database */
	char db_path[1024];
    sprintf(db_path, "%s/%s", db_dir, db_name);
	
	char *err = NULL;
	db->opts = leveldb_options_create();
    leveldb_options_set_env(db->opts, env);

	if (cache_buf_size > 0)
    	leveldb_options_set_write_buffer_size(db->opts, cache_buf_size);

	db->filtpol = leveldb_filterpolicy_create_bloom(10);

    leveldb_options_set_filter_policy(db->opts, db->filtpol);
    leveldb_options_set_max_file_size(db->opts, DB_MAX_FILE_SIZE);
    leveldb_options_set_compression(db->opts, compr);
    leveldb_options_set_block_size(db->opts, blksz);
    leveldb_options_set_create_if_missing(db->opts, 1);
    db->db = leveldb_open(db->opts, db_path, &err);

    if (err) {
		logerrf("txdb open %s fail: %s", db_name, err);
		/* reset error var */
		leveldb_free(err); 
		return -1;
    }
    
    // Add read and write options keep normal for now until we know how to configure
    db->wopts = leveldb_writeoptions_create();
    db->ropts = leveldb_readoptions_create(); 
	
	return 0;
}

/* For now filedb its used only for txhashes */
static int hashesdb_open(TXDB *db, const char *db_dir, const char *db_name, size_t cache_mem)
{
	char db_path[1024];
	struct stat statbuf;

	db->hashesdb.cache_sz = 0;
	db->hashesdb.cache_capacity = 0;
	db->hashesdb.cache = NULL;
	db->hashesdb.cache_max = cache_mem / sizeof(*db->hashesdb.cache);

	sprintf(db_path, "%s/%s", db_dir, db_name);
	
	// is the dir present?
	if (mkdir(db_path, 0744) && errno != EEXIST) {
		logerrf("txdb failed opening %s: %s", db_path, strerror(errno));
		return -1;
	}


	sprintf(db_path, "%s/%s/index", db_dir, db_name);
	if (stat(db_path, &statbuf) && errno != ENOENT) {
		logerrf("txdb open %s fail: %s (index)", db_name, strerror(errno));
		return -1;
	}
	if ((db->hashesdb.index_fp = fopen(db_path, errno == ENOENT ? "w+b" : "r+b")) == NULL) {
        	logerrf("txdb open %s fail: %s (index)", db_name, strerror(errno));
		return -2;
	}

	sprintf(db_path, "%s/%s/data", db_dir, db_name);
	if (stat(db_path, &statbuf) && errno != ENOENT) {
		logerrf("txdb open %s fail: %s (data)", db_name, strerror(errno));
		return -1;
	}
	if ((db->hashesdb.data_fp = fopen(db_path, errno == ENOENT ? "w+b" : "r+b")) == NULL) {
        logerrf("txdb open %s fail: %s (data)", db_name, strerror(errno));
		return -2;
	}
	
	db->hashesdb.offset = 0;
	if (db->current_height > -1) {
		struct tx_offset of;

		if (fseeko(db->hashesdb.index_fp, HASHES_INDEX_SEEK(db->current_height), SEEK_SET)) {
        		logerrf("txdb open %s fail: canno retrieve last index: %s", db_name, strerror(errno));
			return -1;
		}
		if (fread(&of, sizeof(of), 1, db->hashesdb.index_fp) != 1) {
        		logerrf("txdb open %s fail: canno retrieve last index: %s", db_name, strerror(errno));
			return -1;
		}
		if (fseeko(db->hashesdb.data_fp, of.offset, SEEK_SET)) {
        		logerrf("txdb open %s fail: cannot seek at last position: %s", db_name, strerror(errno));
			return -1;
		}
		db->hashesdb.offset = of.offset;
	}

	return 0;
}

int txdb_open(TXDB *dbptr, const char *db_dir, unsigned int cache_size, long start_height)
{
    FILE *status_fp = NULL;
    char db_path[1024];
    sprintf(db_path, "%s/%s", db_dir, STATUS_FILE_NAME);
    status_fp = fopen(db_path, "rb");
    if (status_fp) {
        if (fread(&dbptr->current_height, sizeof(long), 1, status_fp) != 1) {
            logerrf("txdb open: %s: cant read current height, resetting to %d", STATUS_FILE_NAME, start_height);
            dbptr->current_height = start_height;
        } else {
            loginfof("txdb open: height=%ld", dbptr->current_height);
        }
        fclose(status_fp);
    } else {
        logerrf("txdb open: %s: %s: cant read current height, resetting to %d", STATUS_FILE_NAME, strerror(errno), start_height);
        dbptr->current_height = start_height;
    }

    if ((dbptr->db_env = leveldb_create_default_env()) == NULL)
        return -1;

    if (db_init_open(dbptr->db_env, &dbptr->headers_ptr, db_dir, HEADERS_DB_FILE_NAME, leveldb_no_compression, DB_DEFAULT_BLK_SIZE, 0))
        return -1;

    if (db_init_open(dbptr->db_env, &dbptr->txins_ptr, db_dir, TXINS_DB_FILE_NAME, leveldb_snappy_compression, DB_DEFAULT_BLK_SIZE, cache_size / 3))
        return -1;
	
    if (db_init_open(dbptr->db_env, &dbptr->txouts_ptr, db_dir, TXOUTS_DB_FILE_NAME, leveldb_snappy_compression, DB_DEFAULT_BLK_SIZE, cache_size / 3))
		return -1;

    if (hashesdb_open(dbptr, db_dir, TXHASHES_DB_FILE_NAME, cache_size / 3))
        return -1;

    strcpy(dbptr->db_dir, db_dir);

    pthread_mutex_init(&dbptr->mutex, NULL);
	return 0;
}

int txdb_compact(TXDB *dbptr)
{
    TXDB_LOCK(dbptr);

    logdebugf("txdb: compaction %s", TXOUTS_DB_FILE_NAME);
    leveldb_compact_range(dbptr->txouts_ptr.db, NULL, 0, NULL, 0);

    logdebugf("txdb: compaction %s", TXINS_DB_FILE_NAME);
    leveldb_compact_range(dbptr->txins_ptr.db, NULL, 0, NULL, 0);

    logdebugf("txdb: compaction %s", HEADERS_DB_FILE_NAME);
    leveldb_compact_range(dbptr->headers_ptr.db, NULL, 0, NULL, 0);

    TXDB_UNLOCK(dbptr);
    return 0;
}

static int db_close(struct dbi *db)
{
    leveldb_writeoptions_destroy(db->wopts);
    leveldb_readoptions_destroy(db->ropts);
    leveldb_options_destroy(db->opts);
	leveldb_close(db->db);
	leveldb_filterpolicy_destroy(db->filtpol);
    return 0;
}

int txdb_close(TXDB *dbptr)
{
    if (db_close(&dbptr->headers_ptr)) {
        logerrf("txdb error closing %s db", HEADERS_DB_FILE_NAME);
        return -1;
    }
    if (db_close(&dbptr->txins_ptr)) {
        logerrf("txdb error closing %s db", TXINS_DB_FILE_NAME);
        return -1;
    }
    if (db_close(&dbptr->txouts_ptr)) {
        logerrf("txdb error closing %s db", TXOUTS_DB_FILE_NAME);
        return -1;
    }

    // destroy the leveldb environment
    leveldb_env_destroy(dbptr->db_env);

    if (fflush(dbptr->hashesdb.index_fp)) {
        logerrf("txdb error closing %s (index) db", TXHASHES_DB_FILE_NAME);
        return -1;
    }
    fclose(dbptr->hashesdb.index_fp);
    if (fflush(dbptr->hashesdb.data_fp)) {
        logerrf("txdb error closing %s (data) db", TXHASHES_DB_FILE_NAME);
        return -1;
    }
    fclose(dbptr->hashesdb.data_fp);

    /* Clear cache */

	dbptr->hashesdb.cache_sz = 0;
	dbptr->hashesdb.cache_capacity = 0;
	if (dbptr->hashesdb.cache)
		free(dbptr->hashesdb.cache);

    pthread_mutex_destroy(&dbptr->mutex);
	return 0;
}

size_t txdb_flush(TXDB *dbptr)
{
    TXDB_LOCK(dbptr);

    FILE *status_fp = NULL;
    char db_path[1024];
    int ret = 0;

    if (fflush(dbptr->hashesdb.index_fp)) {
        logerrf("txdb error closing %s (index) db", TXHASHES_DB_FILE_NAME);
        ret = -1;
        goto flush_end;
    }
    if (fflush(dbptr->hashesdb.data_fp)) {
        logerrf("txdb error closing %s (data) db", TXHASHES_DB_FILE_NAME);
        ret = -1;
        goto flush_end;
    }

    sprintf(db_path, "%s/%s", dbptr->db_dir, STATUS_FILE_NAME);
    status_fp = fopen(db_path, "wb");
    if (!status_fp) {
        logerrf("txdb open: %s: %s", STATUS_FILE_NAME, strerror(errno));
        ret = -1;
        goto flush_end;
    }
    if (fwrite(&dbptr->current_height, sizeof(long), 1, status_fp) != 1) {
        logerrf("txdb open: %s: cant write current height", STATUS_FILE_NAME);
        ret = -1;
        goto flush_end;
    }

flush_end:
    if (status_fp)
        fclose(status_fp);
    TXDB_UNLOCK(dbptr);
    return ret;
}

// DB put / get
static int db_put(struct dbi *db, void *key, size_t key_sz, void *dp, size_t data_sz)
{
	char *err = NULL;
	leveldb_put(db->db, db->wopts, (char*) key, key_sz, (char*) dp, data_sz, &err);

    if (err) {
		logerrf("db put error %s", err);
		leveldb_free(err); 
		return -1;
    }
    
	return 0;
}

int db_get(struct dbi *db, const void *key, size_t key_sz, void *data_ptr, size_t data_sz)
{
	char *err = NULL;
	size_t read_sz = 0;
	char *read_ptr = leveldb_get(db->db, db->ropts, (char*) key, key_sz, &read_sz, &err);

	//FIXME specify errors!
    if (err) {
		logerrf("db get error %s", err);
		leveldb_free(err); 
		return -1;
    	}
    
    	if (!read_ptr)
		return -1; // key not found
    
    	if (read_sz != data_sz) {
		leveldb_free(read_ptr); 
		return -1; // size mismatch
	}
	
	// if size matches then ok we can copy data!
	if (data_ptr)
		memcpy(data_ptr, read_ptr, data_sz);
    
    leveldb_free(read_ptr);
    return 0;
}

static int hashesdb_put(TXDB *db, uint32_t height, uint16_t count, uint8_t *data, size_t size)
{
    if (ftello(db->hashesdb.index_fp) != HASHES_INDEX_SEEK(height)) {
        fseeko(db->hashesdb.index_fp, HASHES_INDEX_SEEK(height), SEEK_SET);
    }
    if (ftello(db->hashesdb.data_fp) != db->hashesdb.offset) {
        fseeko(db->hashesdb.data_fp, db->hashesdb.offset, SEEK_SET);
    }

    // write the new (offset, txcount) pair for that block, block index handle that no need for writing block index
    struct tx_offset of;
    of.offset = db->hashesdb.offset;
    of.tx_count = count;
    if (fwrite(&of, sizeof(of), 1, db->hashesdb.index_fp) != 1) {
    	logerrf("txdb write error: hashesdb: %s", strerror(errno));
	return -1;
    }

    db->hashesdb.offset += size;
    if (fwrite(data, 1, size, db->hashesdb.data_fp) != size) {
    	logerrf("txdb write error: hashesdb: %s", strerror(errno));
	return -1;
    }
    return 0;
}

static int hashesdb_cache_get(TXDB *dbptr, uint32_t height, uint16_t tx_index, uint8_t *hash)
{
	size_t i;
	if (!dbptr->hashesdb.cache)
		return -1;

	for (i = 0; i < dbptr->hashesdb.cache_sz; i++) {
		if (dbptr->hashesdb.cache[i].height == height && dbptr->hashesdb.cache[i].tx_index == tx_index) {
			if (hash)
				memcpy(hash, dbptr->hashesdb.cache[i].hash, 32);

			// Increase the seen count
			dbptr->hashesdb.cache[i].seen++;
			return 0;
		}
	}

	return -1;
}

static void hashesdb_cache_put(TXDB *dbptr, uint32_t height, uint16_t tx_index, uint8_t *hash)
{
	size_t i, idx;
  idx = dbptr->hashesdb.cache_sz;
	if (dbptr->hashesdb.cache_capacity < dbptr->hashesdb.cache_max) {
		if (idx + 1 >= dbptr->hashesdb.cache_capacity) {
			dbptr->hashesdb.cache_capacity = MAX(1, dbptr->hashesdb.cache_capacity * 2);
			dbptr->hashesdb.cache = realloc(
				dbptr->hashesdb.cache, 
				dbptr->hashesdb.cache_capacity * sizeof(*dbptr->hashesdb.cache)
			);
		}

		dbptr->hashesdb.cache_sz++;
	} else {
		/*
		 * If cache is full add the new txid to the least seen one,
		 * the seen count is increased every time a txid is requested
		 * from the cache.
		 */
		idx = 0;
		uint32_t least_seen = UINT_MAX;
		for (i = 0; i < dbptr->hashesdb.cache_sz; i++) {
			if (dbptr->hashesdb.cache[i].seen < least_seen) {
				least_seen = dbptr->hashesdb.cache[i].seen;
				idx = i;
			}
		}
	}
	
	memcpy(dbptr->hashesdb.cache[idx].hash, hash, 32);
	dbptr->hashesdb.cache[idx].height = height;
	dbptr->hashesdb.cache[idx].tx_index = tx_index;
	dbptr->hashesdb.cache[idx].seen = 1;
}

static leveldb_iterator_t *create_iterator_at(struct dbi *db, const void *key, size_t key_sz)
{
    char *err = NULL;
    leveldb_iterator_t *iter = leveldb_create_iterator(db->db, db->ropts);
    leveldb_iter_seek(iter, (char*) key, key_sz);
    leveldb_iter_get_error(iter, &err);

    if (err) {
        logdebugf("txdb create iter error: %s", err);
        leveldb_free(err);
        leveldb_iter_destroy(iter);
        return NULL;
    }

    if (!leveldb_iter_valid(iter)) {
        leveldb_iter_destroy(iter);
        return NULL;
    }

    return iter;
}

static int txdb_get_txin(TXDB *dbptr, uint8_t *txid_prefix, uint16_t prev_out_index, struct txin_dbt *in_dbt)
{
    struct txin_key txink;
    txink.prev_out_index = prev_out_index;
    memcpy(txink.txid_prefix, txid_prefix, 8);
    
    return db_get(&dbptr->txins_ptr, &txink, sizeof(txink), in_dbt, sizeof(struct txin_dbt));
}

static int txdb_lookup_txhash(TXDB *dbptr, uint8_t *tx_hash, uint32_t height, uint16_t tx_index)
{
    if (height > dbptr->current_height)
        return -1;

    if (hashesdb_cache_get(dbptr, height, tx_index, tx_hash) == 0)
        return 0;

    struct tx_offset of;
    if (fseeko(dbptr->hashesdb.index_fp, HASHES_INDEX_SEEK(height), SEEK_SET)) {
        logerrf("txdb error reading index of txhash %d at height %d: %s", tx_index, height, strerror(errno));
        return -1;
    }
    if (fread(&of, sizeof(of), 1, dbptr->hashesdb.index_fp) != 1) {
        logerrf("txdb error reading index of txhash %d at height %d: %s", tx_index, height, strerror(errno));
        return -1;
    }
    if (tx_index >= of.tx_count) {
        logerrf("txdb error tx index out of range: %d at height %d: %s", tx_index, height, strerror(errno));
        return -1;
    }

    if (fseeko(dbptr->hashesdb.data_fp, of.offset + tx_index * 32, SEEK_SET)) {
        logerrf("txdb error reading txhash %d at height %d: %s", tx_index, height, strerror(errno));
        return -1;
    }
    if (fread(tx_hash, 1, 32, dbptr->hashesdb.data_fp) != 32) {
        logerrf("txdb error reading txhash %d at height %d: %s", tx_index, height, strerror(errno));
        return -1;
    }

    hashesdb_cache_put(dbptr, height, tx_index, tx_hash);
    return 0;
}

size_t txdb_lookup_utxos(TXDB *dbptr, const uint8_t *scripthash, Utxo **utxosp, int mode)
{
	int ret = 0;
    size_t utxo_sz = 0;
    size_t utxos_capacity = 0;
    
    struct utxo_key seek_key;
    seek_key.height = 0;
    memcpy(seek_key.scripthash_prefix, scripthash, 8);

    TXDB_LOCK(dbptr);

    leveldb_iterator_t *iter = create_iterator_at(&dbptr->txouts_ptr, &seek_key, sizeof(seek_key));
    if (!iter) {
        logdebugf("utxo cannot be found %ul", *((uint64_t*)scripthash));
        utxo_sz = 0;
        goto lookup_utxos_end;
    }

	char *data = NULL;
    uint8_t txhash[32];
    size_t data_len;
    struct utxo_key ukey;
    struct utxo_dbt udbt;
    for (leveldb_iter_next(iter); leveldb_iter_valid(iter); leveldb_iter_next(iter)) {
        data = (char*) leveldb_iter_key(iter, &data_len);
        assert(data_len == sizeof(ukey));

		memcpy(&ukey, data, sizeof(ukey));
        if (!HASH256_EQ(ukey.scripthash_prefix, scripthash))
            break;

        data = (char*) leveldb_iter_value(iter, &data_len);
        assert(data_len == sizeof(udbt));

		memcpy(&udbt, data, sizeof(udbt));
        if ((ret = txdb_lookup_txhash(dbptr, txhash, ukey.height, udbt.tx_index))) {
            break;
        }

        //Is there a better way?
        if (mode & TXDB_UNSPENT) {
            if (!txdb_get_txin(dbptr, txhash, udbt.tx_pos, NULL)) { // this way we save ~ 14gb of space
                continue;
            }
        }

        if (utxo_sz >= utxos_capacity) {
            utxos_capacity = MAX(utxos_capacity, 1) * 2;
            (*utxosp) = (Utxo*) realloc((*utxosp), utxos_capacity * sizeof(Utxo));
        }

        Utxo *utxo = *utxosp + utxo_sz++;
        utxo->height = ukey.height;
        utxo->value = udbt.value;
        utxo->tx_index = udbt.tx_index;
        utxo->tx_pos = udbt.tx_pos;
        memcpy(utxo->txhash, txhash, sizeof(txhash));
    }

    leveldb_iter_destroy(iter);

    if (ret) {
        logerrf("txdb utxo lookup error %d", ret);
        utxo_sz = 0;
    }

lookup_utxos_end:
    TXDB_UNLOCK(dbptr);
	return utxo_sz;
}

int history_item_comp(const void *a, const void *b)
{
    /* If history items are in the same block then sort using the tx index */
    int diff = ((HistoryItem*) a)->height - ((HistoryItem*) b)->height;
    if (diff == 0)
        diff = ((HistoryItem*) a)->tx_index - ((HistoryItem*) b)->tx_index;

    return diff;
}

size_t txdb_history(TXDB *dbptr, uint8_t *scripthash, HistoryItem **historyp, size_t limit)
{
    int ret = 0;
    int input_found;
    size_t hist_sz = 0;
    size_t hist_capacity = 0;
    
    struct utxo_key seek_key;
    seek_key.height = 0;
    memcpy(seek_key.scripthash_prefix, scripthash, 8);

    TXDB_LOCK(dbptr);

    leveldb_iterator_t *iter = create_iterator_at(&dbptr->txouts_ptr, &seek_key, sizeof(seek_key));
    if (!iter) {
        logdebugf("utxo cannot be found %ul", *((uint64_t*)scripthash));
        hist_sz = 0;
        goto history_end;
    }

	char *data = NULL;
    size_t data_len, i;
    struct txin_dbt in_dbt;
    struct utxo_key ukey;
    struct utxo_dbt udbt;
    for (leveldb_iter_next(iter); leveldb_iter_valid(iter) && hist_sz < limit; leveldb_iter_next(iter)) {
        data = (char*) leveldb_iter_key(iter, &data_len);
        assert(data_len == sizeof(ukey));

		memcpy(&ukey, data, sizeof(ukey));
        if (!HASH256_EQ(ukey.scripthash_prefix, scripthash))
            break;

        data = (char*) leveldb_iter_value(iter, &data_len);
        assert(data_len == sizeof(udbt));

		memcpy(&udbt, data, sizeof(udbt));
        if (hist_sz + 2 > hist_capacity) {
            hist_capacity = MAX(hist_capacity, 1) * 2;
            (*historyp) = (HistoryItem*) realloc((*historyp), hist_capacity * sizeof(HistoryItem));
        }

        HistoryItem *hi = *historyp + hist_sz++;
        hi->height = ukey.height;
        hi->tx_index = udbt.tx_index;
        if ((ret = txdb_lookup_txhash(dbptr, hi->txhash, ukey.height, udbt.tx_index))) {
            break;
        }

        /*
            If there is an input using this utxo
            Get the height and txHash
        */
        if (txdb_get_txin(dbptr, hi->txhash, udbt.tx_pos, &in_dbt) == 0) {
            /*
                A transaction can have multiple provouts from different blocks, so
                we need to check if the output transaction is already added to the history
                to avoid duplicates.
            */
            input_found = 0;
            for (i = 0; i < hist_sz; i++) {
                hi = *historyp + i;
                input_found = in_dbt.height == hi->height && in_dbt.tx_index == hi->tx_index;
                if (input_found)
                    break;
            }

            if (!input_found) {
                hi = *historyp + hist_sz++;
                hi->height = in_dbt.height;
                hi->tx_index = in_dbt.tx_index;
                if ((ret = txdb_lookup_txhash(dbptr, hi->txhash, in_dbt.height, in_dbt.tx_index))) {
                    break;
                }
            }
        }
		
	}

    leveldb_iter_destroy(iter);

    if (ret) {
        logerrf("txdb history error %d", ret);
        hist_sz = 0;
        goto history_end;
    }

	// sorts the result in blockchain order
    if (hist_sz)
		qsort(*historyp, hist_sz, sizeof(HistoryItem), &history_item_comp);

history_end:
    TXDB_UNLOCK(dbptr);
    return hist_sz;
}

int txdb_lookup_txhashes_at_height(TXDB *dbptr, HashesVec *hashes, uint32_t height)
{
    int ret = 0;
    TXDB_LOCK(dbptr);

    if (height > dbptr->current_height) {
        ret = -1;
        goto lookup_txhashes_end;
    }

	ssize_t data_offs; 
    struct tx_offset of;
    if (fseeko(dbptr->hashesdb.index_fp, HASHES_INDEX_SEEK(height), SEEK_SET)) {
		logerrf("txdb error reading txhash indexes at height %d: %s", height, strerror(errno));
        ret = -1;
        goto lookup_txhashes_end;
	}
    if (fread(&of, sizeof(of), 1, dbptr->hashesdb.index_fp) != 1) {
		logerrf("txdb error reading txhash indexes at height %d: %s", height, strerror(errno));
        ret = -1;
        goto lookup_txhashes_end;
	}

	data_offs = ftello(dbptr->hashesdb.data_fp);	

    uint16_t i;
	uint8_t tx_hash[32];
    for (i = 0; i < of.tx_count; i++) {
		if (hashesdb_cache_get(dbptr, height, i, tx_hash)) {
			/* 
			 * If the txid is not in cache then seek at offset position, retrieve the
			 * txid and add it to cache
			 */
			
			if (data_offs != of.offset && fseeko(dbptr->hashesdb.data_fp, of.offset, SEEK_SET)) {
				logerrf("txdb error reading txhashes at height %d: %s", height, strerror(errno));
                ret = -1;
                goto lookup_txhashes_end;
			}		

			if (fread(tx_hash, 1, 32, dbptr->hashesdb.data_fp) != 32) {
				logerrf("txdb error reading txhashes at height %d: %s", height, strerror(errno));
                ret = -1;
                goto lookup_txhashes_end;
			}

			data_offs = of.offset;
			hashesdb_cache_put(dbptr, height, i, tx_hash);
		}
		
        hashes_vec_add(hashes, (uint8_t*) tx_hash);
    }
	
	// not found tx at index 0 this means that this height does not exists! NOTE this should never happen!
    if (hashes->size == 0) {
        ret = -1;
        goto lookup_txhashes_end;
    }

lookup_txhashes_end:
    TXDB_UNLOCK(dbptr);
    return ret;
}

int txdb_store_block_header(TXDB *dbptr, const uint8_t *data, uint32_t height)
{
    int ret = 0;
    TXDB_LOCK(dbptr);
    ret = db_put(&dbptr->headers_ptr, &height, sizeof(height), (uint8_t*) data, BLOCK_HEADER_SIZE);
    TXDB_UNLOCK(dbptr);
    return ret;
}

int txdb_get_block_header(TXDB *dbptr, uint8_t *header, uint32_t height)
{
    int ret = -1;

    TXDB_LOCK(dbptr);
    if (height <= dbptr->current_height) {
        ret = db_get(&dbptr->headers_ptr, &height, sizeof(height), header, BLOCK_HEADER_SIZE);
    }

    TXDB_UNLOCK(dbptr);
    return ret;
}

// int txdb_store_txs(TXDB *dbptr, BtcTx *txs, size_t txs_sz, uint32_t height)
// {
//     int ret = 0;
//     size_t itx, i;
    
//     struct utxo_key ukey;
//     struct utxo_dbt udbt;
    
//     struct txin_key in_key;
//     struct txin_dbt in_dbt;
//     for (itx = 0; itx < txs_sz; itx++) {
//         assert(itx < USHRT_MAX);

//         if (itx > 0) {
//             /* We do not store coinbase tx inputs because a coinbase tx has dummy inputs */
//             for (i = 0; i < txs[itx].tx_in_count; i++) {
//                 assert(txs[itx].tx_in[i].prev_out_index < USHRT_MAX);
                
//                 memcpy(in_key.txid_prefix, txs[itx].tx_in[i].prev_out_hash, sizeof(in_key.txid_prefix));
//                 in_key.prev_out_index = (uint16_t) txs[itx].tx_in[i].prev_out_index;

//                 memset(&in_dbt, 0, sizeof(struct txin_dbt));
//                 in_dbt.height = height;
//                 in_dbt.tx_index = (uint16_t) itx;

//                 if ((ret = db_put(&dbptr->txins_ptr, &in_key, sizeof(in_key), &in_dbt, sizeof(in_dbt)))) {
//                     logerrf("txdb: error storing txins");
//                     return ret;
//                 }
//             }
//         }
//     }
    
//     for (itx = 0; itx < txs_sz; itx++) {
// 		for (i = 0; i < txs[itx].tx_out_count; i++) {
//             if (IS_SCRIPT_OP_RETURN(txs[itx].tx_out[i].pk_script, txs[itx].tx_out[i].pk_script_len))
//                 continue;

//             assert(i < USHRT_MAX);
            
//             memcpy(ukey.scripthash_prefix, txs[itx].tx_out[i].pk_script_hash, sizeof(ukey.scripthash_prefix));
//             ukey.height = 0;
            
//             // store the zero scripthash key, this is used as a seek start point, empty value
//             if ((ret = db_put(&dbptr->txouts_ptr, &ukey, sizeof(ukey), "", 0))) {
//                 logerrf("txdb: error storing txouts");
//                 return ret;
//             }

//             ukey.height = height;

//             memset(&udbt, 0, sizeof(struct utxo_dbt));
//             udbt.value = txs[itx].tx_out[i].value;
//             udbt.tx_pos = (uint16_t) i;
//             udbt.tx_index = (uint16_t) itx;

//             if (txs[itx].tx_out[i].pk_script_len > 0) {
//                 if ((ret = db_put(&dbptr->txouts_ptr, &ukey, sizeof(ukey), &udbt, sizeof(udbt)))) {
//                     logerrf("txdb: error storing txouts");
//                     return ret;
//                 }
//             }
//         }
// 	}

//     uint8_t *hashes_buf = (uint8_t*) malloc(txs_sz * 32 * sizeof(uint8_t));
//     for (itx = 0; itx < txs_sz; itx++) {
//         memcpy(hashes_buf + (i * 32), txs[itx].txid, 32);
// 	}

//     ret = hashesdb_put(dbptr, height, txs_sz, hashes_buf, txs_sz * 32 * sizeof(uint8_t));
//     free(hashes_buf);
//     return ret;
// }

int txdb_bulk_store_txs(TXDB *dbptr, BtcTx *txs, size_t txs_sz, uint32_t height)
{
    int ret = 0;
    size_t itx, i;

    char *err = NULL;
    struct utxo_key ukey;
    struct utxo_dbt udbt;

    struct txin_key in_key;
    struct txin_dbt in_dbt;

    TXDB_LOCK(dbptr);

    leveldb_writebatch_t* batch = leveldb_writebatch_create();
    for (itx = 0; itx < txs_sz; itx++) {
        assert(itx < USHRT_MAX);

        if (itx > 0) {
            /* We do not store coinbase tx inputs because a coinbase tx has dummy inputs */
            for (i = 0; i < txs[itx].tx_in_count; i++) {
                assert(txs[itx].tx_in[i].prev_out_index < USHRT_MAX);

                memcpy(in_key.txid_prefix, txs[itx].tx_in[i].prev_out_hash, sizeof(in_key.txid_prefix));
                in_key.prev_out_index = (uint16_t) txs[itx].tx_in[i].prev_out_index;

                memset(&in_dbt, 0, sizeof(struct txin_dbt));
                in_dbt.height = height;
                in_dbt.tx_index = (uint16_t) itx;

                leveldb_writebatch_put(batch, (char*) &in_key, sizeof(in_key), (char*) &in_dbt, sizeof(in_dbt));
            }
        }
    }

    leveldb_write(dbptr->txins_ptr.db, dbptr->txins_ptr.wopts, batch, &err);
    if (err) {
    	leveldb_writebatch_destroy(batch);
        logerrf("txdb: bulk store txins error %s", err);
        leveldb_free(err);
        ret = -1;
        goto store_txs_end;
    }

    leveldb_writebatch_destroy(batch);
    batch = leveldb_writebatch_create();
    for (itx = 0; itx < txs_sz; itx++) {
        for (i = 0; i < txs[itx].tx_out_count; i++) {
            if (IS_SCRIPT_OP_RETURN(txs[itx].tx_out[i].pk_script, txs[itx].tx_out[i].pk_script_len))
                continue;

            assert(i < USHRT_MAX);

            memcpy(ukey.scripthash_prefix, txs[itx].tx_out[i].pk_script_hash, sizeof(ukey.scripthash_prefix));
            ukey.height = 0;

            // store the zero scripthash key, this is used as a seek start point, empty value
            leveldb_writebatch_put(batch, (char*) &ukey, sizeof(ukey), "", 0);

            ukey.height = height;

            memset(&udbt, 0, sizeof(struct utxo_dbt));
            udbt.value = txs[itx].tx_out[i].value;
            udbt.tx_pos = (uint16_t) i;
            udbt.tx_index = (uint16_t) itx;

            if (txs[itx].tx_out[i].pk_script_len > 0)
                leveldb_writebatch_put(batch, (char*) &ukey, sizeof(ukey), (char*) &udbt, sizeof(udbt));
        }
    }
    
    leveldb_write(dbptr->txouts_ptr.db, dbptr->txouts_ptr.wopts, batch, &err);
    if (err) {
    	leveldb_writebatch_destroy(batch);
        logerrf("txdb: bulk store txouts error %s", err);
        leveldb_free(err);
        ret = -1;
        goto store_txs_end;
    }

    leveldb_writebatch_destroy(batch);
    
    uint8_t *hashes_buf = (uint8_t*) malloc(txs_sz * 32);
    for (itx = 0; itx < txs_sz; itx++) {
         memcpy(hashes_buf + (itx * 32), txs[itx].txid, 32);
    }

    /* storing the txhashes */
    if (hashesdb_put(dbptr, height, txs_sz, hashes_buf, txs_sz * 32 * sizeof(uint8_t))) {
         logerrf("txdb: error storing txhashes");
         free(hashes_buf);
         ret = -1;
         goto store_txs_end;
    }
    free(hashes_buf);

store_txs_end:
    TXDB_UNLOCK(dbptr);
    return ret;
}
