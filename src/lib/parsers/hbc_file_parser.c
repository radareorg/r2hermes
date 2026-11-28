/* r2hermes - BSD - Copyright 2025-2026 - pancake */

#include <hbc/parser.h>
#include <r_lib.h>
#include <r_util/r_str.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Unpack the function-header flags byte into the header struct. */
static void unpack_function_flags(FunctionHeader *h, u8 flags) {
	h->prohibitInvoke = flags & 0x3u;
	h->strictMode = (flags >> 2) & 0x1u;
	h->hasExceptionHandler = (flags >> 3) & 0x1u;
	h->hasDebugInfo = (flags >> 4) & 0x1u;
	h->overflowed = (flags >> 5) & 0x1u;
	h->unused = (flags >> 6) & 0x3u;
}

/* Initialize HBC reader */
Result _hbc_reader_init(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}
	memset (reader, 0, sizeof (HBCReader));
	return SUCCESS_RESULT ();
}

/* Clean up HBC reader */
Result _hbc_reader_cleanup(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}

	/* Clean up file buffer */
	if (reader->file_buffer) {
		r_unref (reader->file_buffer);
	}
	free (reader->file_bytes_cache);

	/* Clean up function data */
	if (reader->function_headers) {
		for (u32 i = 0; i < reader->header.functionCount; i++) {
			free (reader->function_headers[i].bytecode);
		}
		free (reader->function_headers);
	}

	if (reader->function_id_to_exc_handlers) {
		for (u32 i = 0; i < reader->header.functionCount; i++) {
			free (reader->function_id_to_exc_handlers[i].handlers);
		}
		free (reader->function_id_to_exc_handlers);
	}

	free (reader->function_id_to_debug_offsets);

	/* Clean up string data */
	free (reader->string_kinds);
	free (reader->identifier_hashes);
	free (reader->small_string_table);
	free (reader->overflow_string_table);

	if (reader->strings) {
		for (u32 i = 0; i < reader->header.stringCount; i++) {
			free (reader->strings[i]);
		}
		free (reader->strings);
	}

	/* Clean up array and object data */
	free (reader->literal_values);
	if (reader->arrays != reader->literal_values) {
		free (reader->arrays);
	}
	free (reader->object_keys);
	if (reader->object_values != reader->literal_values) {
		free (reader->object_values);
	}
	free (reader->object_shapes);

	/* Clean up BigInt data */
	free (reader->bigint_values);

	/* Clean up RegExp data */
	free (reader->regexp_table);
	free (reader->regexp_storage);

	/* Clean up CJS module data */
	if (reader->header.version < 77) {
		free (reader->cjs_module_ids);
	} else {
		free (reader->cjs_modules);
	}

	/* Clean up function source data */
	free (reader->function_sources);

	/* Clean up debug info */
	free (reader->debug_string_table);
	free (reader->debug_string_storage);
	if (reader->debug_filenames) {
		for (u32 i = 0; i < reader->debug_info_header.filename_count; i++) {
			free (reader->debug_filenames[i]);
		}
		free (reader->debug_filenames);
	}
	free (reader->debug_file_regions);
	free (reader->sources_data_storage);
	free (reader->scope_desc_data_storage);
	free (reader->textified_data_storage);
	free (reader->string_table_storage);

	/* Clean up bytecode module */
	/* Note: this will be implemented later when we define the bytecode modules */

	/* Reset all fields */
	memset (reader, 0, sizeof (HBCReader));

	return SUCCESS_RESULT ();
}

/* Read file into buffer */
Result _hbc_reader_read_file(HBCReader *reader, const char *filename) {
	if (!reader || !filename) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments for _hbc_reader_read_file");
	}

	reader->file_buffer = r_buf_new_from_file (filename);
	if (!reader->file_buffer) {
		return ERROR_RESULT (RESULT_ERROR_FILE_NOT_FOUND, "Failed to open file");
	}

	/* Quick validation that this looks like a Hermes bytecode file */
	if (r_buf_size (reader->file_buffer) < 40) { /* Minimum size for a valid header */
		return ERROR_RESULT (RESULT_ERROR_INVALID_FORMAT, "File too small to be a valid Hermes bytecode file");
	}

	/* Check for Hermes magic number */
	u64 magic = r_buf_read_le64_at (reader->file_buffer, 0);

	if (magic != HEADER_MAGIC) {
		/* Check if this might be a bundle file that needs preprocessing */
		char signature[10] = { 0 };
		if (r_buf_size (reader->file_buffer) > 9 && r_buf_read_at (reader->file_buffer, 0, (u8 *)signature, 9) == 9) {
			signature[9] = '\0';

			if (!strcmp (signature, "function(") || (signature[0] == '{' && strchr (signature, ':') != NULL)) {
				return ERROR_RESULT (RESULT_ERROR_INVALID_FORMAT,
					"This appears to be a JavaScript bundle file, not a compiled Hermes bytecode file. "
					"You may need to extract the bytecode from the bundle first.");
			}
		}

#if 0
		fprintf (stderr, "Warning: File does not start with Hermes bytecode magic number (found 0x%016llx, expected 0x%016llx).\n", (unsigned long long)magic, (unsigned long long)HEADER_MAGIC);
		fprintf (stderr, "This file may not be a Hermes bytecode file or might be corrupted.\n");
#endif
	}

	return SUCCESS_RESULT ();
}

static Result align_over_padding(RBuffer *buf, size_t padding_amount) {
	if (!buf || padding_amount == 0) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid align arguments");
	}
	ut64 pos = r_buf_tell (buf);
	ut64 aligned = R_ROUND (pos, padding_amount);
	if (aligned > r_buf_size (buf)) {
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Buffer overflow in align");
	}
	r_buf_seek (buf, aligned, R_BUF_SET);
	return SUCCESS_RESULT ();
}

static size_t remaining_bytes(RBuffer *buf) {
	ut64 pos = r_buf_tell (buf);
	ut64 size = r_buf_size (buf);
	if (pos > size) {
		return 0;
	}
	return (size_t) (size - pos);
}

static bool has_remaining_bytes(RBuffer *buf, size_t bytes) {
	ut64 pos = r_buf_tell (buf);
	ut64 size = r_buf_size (buf);
	return pos <= size && bytes <= size - pos;
}

static Result checked_count_size(u32 count, size_t elem_size, size_t *out, const char *what) {
	if (elem_size && (size_t)count > SIZE_MAX / elem_size) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_FORMAT, what);
	}
	*out = (size_t)count * elem_size;
	return SUCCESS_RESULT ();
}

static Result require_remaining_bytes(const HBCReader *reader, size_t bytes, const char *what) {
	if (!has_remaining_bytes (reader->file_buffer, bytes)) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_FORMAT, what);
	}
	return SUCCESS_RESULT ();
}

static Result require_counted_table(const HBCReader *reader, u32 count, size_t elem_size, size_t *out, const char *what) {
	RETURN_IF_ERROR (checked_count_size (count, elem_size, out, what));
	return require_remaining_bytes (reader, *out, what);
}

static Result read_exception_handlers_current(HBCReader *reader, u32 function_id, u32 bytecode_size) {
	u32 count = 0;
	count = r_buf_read_le32 (reader->file_buffer);
	size_t remaining = r_buf_size (reader->file_buffer) - r_buf_tell (reader->file_buffer);
	if (count > remaining / (3 * sizeof (u32)) || count > bytecode_size) {
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Exception handler table is out of bounds");
	}
	ExceptionHandlerInfo *handlers = NULL;
	if (count) {
		size_t handlers_size = 0;
		RETURN_IF_ERROR (checked_count_size (count, sizeof (ExceptionHandlerInfo), &handlers_size, "Exception handler table is too large"));
		handlers = (ExceptionHandlerInfo *)malloc (handlers_size);
		if (!handlers) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate exception handlers");
		}
	}
	for (u32 i = 0; i < count; i++) {
		handlers[i].start = r_buf_read_le32 (reader->file_buffer);
		handlers[i].end = r_buf_read_le32 (reader->file_buffer);
		handlers[i].target = r_buf_read_le32 (reader->file_buffer);
	}
	ExceptionHandlerList *list = &reader->function_id_to_exc_handlers[function_id];
	free (list->handlers);
	list->handlers = handlers;
	list->count = count;
	return SUCCESS_RESULT ();
}

static Result read_exception_handlers(HBCReader *reader, u32 function_id, u32 info_offset) {
	if (info_offset > r_buf_size (reader->file_buffer)) {
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Exception info offset is out of bounds");
	}
	r_buf_seek (reader->file_buffer, info_offset, R_BUF_SET);
	RETURN_IF_ERROR (align_over_padding (reader->file_buffer, 4));
	u32 bytecode_size = UINT32_MAX;
	if (reader->function_headers && function_id < reader->header.functionCount) {
		bytecode_size = reader->function_headers[function_id].bytecodeSizeInBytes;
	}
	return read_exception_handlers_current (reader, function_id, bytecode_size);
}

static Result read_function_debug_offset_current(HBCReader *reader, u32 function_id) {
	u32 debug_offset = 0;
	debug_offset = r_buf_read_le32 (reader->file_buffer);
	reader->function_id_to_debug_offsets[function_id].source_locations = debug_offset;
	return SUCCESS_RESULT ();
}

static Result read_v98_large_function_header(HBCReader *reader, FunctionHeader *header, u32 function_id) {
	u32 env_size = 0;
	u32 cache_indexes = 0;
	u32 flags = 0;
	header->offset = r_buf_read_le32 (reader->file_buffer);
	header->paramCount = r_buf_read_le32 (reader->file_buffer);
	(void)r_buf_read_le32 (reader->file_buffer);
	header->bytecodeSizeInBytes = r_buf_read_le32 (reader->file_buffer);
	header->functionName = r_buf_read_le32 (reader->file_buffer);
	header->infoOffset = r_buf_read_le32 (reader->file_buffer);
	env_size = r_buf_read_le32 (reader->file_buffer);
	header->frameSize = r_buf_read_le32 (reader->file_buffer);
	cache_indexes = r_buf_read_le32 (reader->file_buffer);
	flags = r_buf_read_le32 (reader->file_buffer);
	header->environmentSize = (u8)env_size;
	header->highestReadCacheIndex = (u8) (cache_indexes & 0xFFu);
	header->highestWriteCacheIndex = (u8) ((cache_indexes >> 8) & 0xFFu);
	unpack_function_flags (header, (u8)flags);
	if (header->hasExceptionHandler) {
		RETURN_IF_ERROR (read_exception_handlers_current (reader, function_id, header->bytecodeSizeInBytes));
	}
	if (header->hasDebugInfo) {
		RETURN_IF_ERROR (read_function_debug_offset_current (reader, function_id));
	}
	return SUCCESS_RESULT ();
}

/* Read and validate the header */
Result _hbc_reader_read_header(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}

	/* Seek to the beginning of the file */
	r_buf_seek (reader->file_buffer, 0, R_BUF_SET);

	/* Read the magic number */
	u64 magic;
	magic = r_buf_read_le64 (reader->file_buffer);

	if (magic != HEADER_MAGIC) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_FORMAT, "Invalid Hermes bytecode file (wrong magic number)");
	}

	reader->header.magic = magic;

	/* Read the version */
	u32 version;
	version = r_buf_read_le32 (reader->file_buffer);
	reader->header.version = version;

	/* Check for supported version */
	if (version < 72) {
		return ERROR_RESULT (RESULT_ERROR_UNSUPPORTED_VERSION,
			"Unsupported bytecode version (too old, minimum supported is 72)");
	}

	if (version > 99) {
		fprintf (stderr, "Warning: Version %u is newer than the latest supported version (99). Some features may not work correctly.\n", version);
	}

	/* Read the source hash */
	if (r_buf_read (reader->file_buffer, reader->header.sourceHash, SHA1_NUM_BYTES) != SHA1_NUM_BYTES) {
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to read source hash");
	}

	/* Read the file length */
	reader->header.fileLength = r_buf_read_le32 (reader->file_buffer);

	/* Sanity check on file length */
	if (reader->header.fileLength > r_buf_size (reader->file_buffer)) {
		fprintf (stderr, "Warning: Reported file length (%u) is larger than actual file size (%zu).\n", reader->header.fileLength, (size_t)r_buf_size (reader->file_buffer));
	}

	/* Read the global code index */
	reader->header.globalCodeIndex = r_buf_read_le32 (reader->file_buffer);

	/* Read the function count */
	reader->header.functionCount = r_buf_read_le32 (reader->file_buffer);

	/* Sanity check on function count */
	if (reader->header.functionCount > 1000000) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_FORMAT,
			"Function count unreasonably large, likely not a valid Hermes bytecode file");
	}

	/* Read the string kind count */
	reader->header.stringKindCount = r_buf_read_le32 (reader->file_buffer);

	/* Read the identifier count */
	reader->header.identifierCount = r_buf_read_le32 (reader->file_buffer);

	/* Read the string count */
	reader->header.stringCount = r_buf_read_le32 (reader->file_buffer);

	/* Read the overflow string count */
	reader->header.overflowStringCount = r_buf_read_le32 (reader->file_buffer);

	/* Read the string storage size */
	reader->header.stringStorageSize = r_buf_read_le32 (reader->file_buffer);

	/* Read BigInt fields if present (version >= 87) */
	if (version >= 87) {
		reader->header.bigIntCount = r_buf_read_le32 (reader->file_buffer);
		reader->header.bigIntStorageSize = r_buf_read_le32 (reader->file_buffer);
	} else {
		reader->header.bigIntCount = 0;
		reader->header.bigIntStorageSize = 0;
	}

	/* Read the RegExp count */
	reader->header.regExpCount = r_buf_read_le32 (reader->file_buffer);

	/* Read the RegExp storage size */
	reader->header.regExpStorageSize = r_buf_read_le32 (reader->file_buffer);

	/* Read literal/array buffer size */
	reader->header.literalValueBufferSize = r_buf_read_le32 (reader->file_buffer);

	/* Read the object key buffer size */
	reader->header.objKeyBufferSize = r_buf_read_le32 (reader->file_buffer);

	if (version >= 97) {
		reader->header.objShapeTableCount = r_buf_read_le32 (reader->file_buffer);
		reader->header.arrayBufferSize = reader->header.literalValueBufferSize;
		reader->header.objValueBufferSize = reader->header.literalValueBufferSize;
	} else {
		reader->header.objValueBufferSize = r_buf_read_le32 (reader->file_buffer);
		reader->header.arrayBufferSize = reader->header.literalValueBufferSize;
		reader->header.objShapeTableCount = 0;
	}
	/* Present since Hermes f8c16f6083 (May 2025): every v98 release and v99 */
	if (version >= 98) {
		reader->header.numStringSwitchImms = r_buf_read_le32 (reader->file_buffer);
	} else {
		reader->header.numStringSwitchImms = 0;
	}

	/* Read the segment ID (or CJS module offset for older versions) */
	reader->header.segmentID = r_buf_read_le32 (reader->file_buffer);

	/* Read the CJS module count */
	reader->header.cjsModuleCount = r_buf_read_le32 (reader->file_buffer);

	/* Read the function source count if present (version >= 84) */
	if (version >= 84) {
		reader->header.functionSourceCount = r_buf_read_le32 (reader->file_buffer);
	} else {
		reader->header.functionSourceCount = 0;
	}

	/* Read the debug info offset */
	reader->header.debugInfoOffset = r_buf_read_le32 (reader->file_buffer);

	/* Read the option flags */
	u8 flags;
	flags = r_buf_read8 (reader->file_buffer);

	reader->header.staticBuiltins = (flags & 0x01) != 0;
	reader->header.cjsModulesStaticallyResolved = (flags & 0x02) != 0;
	reader->header.hasAsync = (flags & 0x04) != 0;

	/* Skip padding bytes */
	RETURN_IF_ERROR (align_over_padding (reader->file_buffer, 32));

	return SUCCESS_RESULT ();
}

static Result hbc_reader_alloc_function_tables(HBCReader *reader) {
	reader->function_headers = (FunctionHeader *)calloc (reader->header.functionCount, sizeof (FunctionHeader));
	if (!reader->function_headers) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate function headers");
	}
	reader->function_id_to_exc_handlers = (ExceptionHandlerList *)calloc (reader->header.functionCount, sizeof (ExceptionHandlerList));
	if (!reader->function_id_to_exc_handlers) {
		free (reader->function_headers);
		reader->function_headers = NULL;
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate exception handler lists");
	}
	reader->function_id_to_debug_offsets = (DebugOffsets *)calloc (reader->header.functionCount, sizeof (DebugOffsets));
	if (!reader->function_id_to_debug_offsets) {
		free (reader->function_headers);
		free (reader->function_id_to_exc_handlers);
		reader->function_headers = NULL;
		reader->function_id_to_exc_handlers = NULL;
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate debug offsets");
	}

	return SUCCESS_RESULT ();
}

static void decode_modern_small_function_header(const HBCReader *reader, FunctionHeader *header, u32 raw1, u32 raw2, u32 raw3) {
	const bool compact = reader->header.version >= 98;
	header->offset = raw1 & 0x1FFFFFFu;
	header->paramCount = compact? ((raw1 >> 25) & 0x1Fu): ((raw1 >> 25) & 0x7Fu);
	header->bytecodeSizeInBytes = compact? (raw2 & 0x3FFFu): (raw2 & 0x7FFFu);
	header->functionName = compact? ((raw2 >> 14) & 0xFFu): ((raw2 >> 15) & 0x1FFFFu);
	header->frameSize = raw3 & 0xFFu;
	header->highestReadCacheIndex = (raw3 >> 8) & 0xFFu;
	header->highestWriteCacheIndex = compact? ((raw3 >> 16) & 0x7Fu): ((raw3 >> 16) & 0xFFu);
	header->environmentSize = compact? ((raw3 >> 23) & 0x1u): 0;
	unpack_function_flags (header, (raw3 >> 24) & 0xFFu);
	header->infoOffset = 0;
	header->bytecode = NULL;
}

static u32 modern_large_header_offset(const HBCReader *reader, const FunctionHeader *header) {
	if (reader->header.version >= 98) {
		return (header->functionName << 24) | (header->offset & 0xFFFFFFu);
	}
	return (header->functionName << 16) | (header->offset & 0xFFFFu);
}

static Result read_modern_large_function_header(HBCReader *reader, FunctionHeader *header, u32 function_id) {
	if (reader->header.version == 98) {
		return read_v98_large_function_header (reader, header, function_id);
	}
	if (reader->header.version >= 99) {
		header->offset = r_buf_read_le32 (reader->file_buffer);
		header->paramCount = r_buf_read_le32 (reader->file_buffer);
		(void)r_buf_read_le32 (reader->file_buffer);
		header->bytecodeSizeInBytes = r_buf_read_le32 (reader->file_buffer);
		header->functionName = r_buf_read_le32 (reader->file_buffer);
		(void)r_buf_read_le32 (reader->file_buffer);
		(void)r_buf_read_le32 (reader->file_buffer);
		header->frameSize = r_buf_read_le32 (reader->file_buffer);
		header->highestReadCacheIndex = r_buf_read8 (reader->file_buffer);
		header->highestWriteCacheIndex = r_buf_read8 (reader->file_buffer);
		header->environmentSize = r_buf_read8 (reader->file_buffer);
		u8 flags = 0;
		flags = r_buf_read8 (reader->file_buffer);
		unpack_function_flags (header, flags);
		if (header->hasExceptionHandler) {
			RETURN_IF_ERROR (align_over_padding (reader->file_buffer, 4));
			RETURN_IF_ERROR (read_exception_handlers_current (reader, function_id, header->bytecodeSizeInBytes));
		}
		if (header->hasDebugInfo) {
			RETURN_IF_ERROR (align_over_padding (reader->file_buffer, 4));
			RETURN_IF_ERROR (read_function_debug_offset_current (reader, function_id));
		}
		return SUCCESS_RESULT ();
	}
	header->offset = r_buf_read_le32 (reader->file_buffer);
	header->paramCount = r_buf_read_le32 (reader->file_buffer);
	header->bytecodeSizeInBytes = r_buf_read_le32 (reader->file_buffer);
	header->functionName = r_buf_read_le32 (reader->file_buffer);
	header->frameSize = r_buf_read_le32 (reader->file_buffer);
	header->highestReadCacheIndex = r_buf_read8 (reader->file_buffer);
	header->highestWriteCacheIndex = r_buf_read8 (reader->file_buffer);
	u8 flags = 0;
	flags = r_buf_read8 (reader->file_buffer);
	unpack_function_flags (header, flags);
	return SUCCESS_RESULT ();
}

static Result validate_function_bytecode_range(const HBCReader *reader, const FunctionHeader *header) {
	if (header->offset > r_buf_size (reader->file_buffer)) {
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Function bytecode offset is out of bounds");
	}
	if (header->bytecodeSizeInBytes > r_buf_size (reader->file_buffer) - header->offset) {
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Function bytecode range is out of bounds");
	}
	return SUCCESS_RESULT ();
}

u32 _hbc_reader_resolve_deduped_size(const HBCReader *reader, const FunctionHeader *fh) {
	if (!reader || !fh || !reader->function_headers) {
		return 0;
	}
	/* Nothing to do if the function already has a non-zero size, or if it
	 * has no offset to dedup against. */
	if (fh->bytecodeSizeInBytes != 0 || fh->offset == 0) {
		return fh->bytecodeSizeInBytes;
	}
	/* Search for a canonical function sharing this offset with a real body.
	 * Deduped functions encode size==0 while pointing at the shared body. */
	for (u32 i = 0; i < reader->header.functionCount; i++) {
		const FunctionHeader *other = &reader->function_headers[i];
		if (other == fh) {
			continue;
		}
		if (other->offset == fh->offset && other->bytecodeSizeInBytes > 0) {
			return other->bytecodeSizeInBytes;
		}
	}
	return 0;
}

static Result load_function_bytecode(HBCReader *reader, FunctionHeader *header) {
	if (!header->bytecodeSizeInBytes) {
		return SUCCESS_RESULT ();
	}
	header->bytecode = (u8 *)malloc (header->bytecodeSizeInBytes);
	if (!header->bytecode) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate bytecode buffer");
	}
	r_buf_seek (reader->file_buffer, header->offset, R_BUF_SET);
	if (r_buf_read (reader->file_buffer, header->bytecode, header->bytecodeSizeInBytes) != header->bytecodeSizeInBytes) {
		free (header->bytecode);
		header->bytecode = NULL;
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to read bytecode");
	}
	return SUCCESS_RESULT ();
}

static Result hbc_reader_read_functions_modern_common(HBCReader *reader, bool load_bytecode) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}

	RETURN_IF_ERROR (align_over_padding (reader->file_buffer, 4));
	RETURN_IF_ERROR (hbc_reader_alloc_function_tables (reader));

	for (u32 i = 0; i < reader->header.functionCount; i++) {
		const size_t header_pos = r_buf_tell (reader->file_buffer);
		if (header_pos + 12 > r_buf_size (reader->file_buffer)) {
			if (load_bytecode) {
				return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Not enough data to read function header");
			}
			reader->header.functionCount = i;
			break;
		}
		u32 raw1 = 0, raw2 = 0, raw3 = 0;
		raw1 = r_buf_read_le32 (reader->file_buffer);
		raw2 = r_buf_read_le32 (reader->file_buffer);
		raw3 = r_buf_read_le32 (reader->file_buffer);

		FunctionHeader *header = &reader->function_headers[i];
		decode_modern_small_function_header (reader, header, raw1, raw2, raw3);
		if (header->overflowed) {
			u32 large_header_offset = modern_large_header_offset (reader, header);
			if (large_header_offset > r_buf_size (reader->file_buffer)) {
				return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Large function header is out of bounds");
			}
			r_buf_seek (reader->file_buffer, large_header_offset, R_BUF_SET);
			RETURN_IF_ERROR (read_modern_large_function_header (reader, header, i));
			r_buf_seek (reader->file_buffer, header_pos + 12, R_BUF_SET);
		}
		RETURN_IF_ERROR (validate_function_bytecode_range (reader, header));
		if (load_bytecode) {
			RETURN_IF_ERROR (load_function_bytecode (reader, header));
			r_buf_seek (reader->file_buffer, header_pos + 12, R_BUF_SET);
		}
	}

	return SUCCESS_RESULT ();
}

/* Read string kinds */
Result _hbc_reader_read_string_kinds(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}

	/* Align buffer */
	RETURN_IF_ERROR (align_over_padding (reader->file_buffer, 4));

	size_t string_kind_entries_size = 0;
	RETURN_IF_ERROR (require_counted_table (reader, reader->header.stringKindCount, sizeof (u32), &string_kind_entries_size, "String kind table is out of bounds"));

	size_t small_string_table_size = 0;
	RETURN_IF_ERROR (checked_count_size (reader->header.stringCount, sizeof (u32), &small_string_table_size, "String table is too large"));
	if (small_string_table_size > r_buf_size (reader->file_buffer)) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_FORMAT, "String count exceeds file bounds");
	}

	/* Allocate string kinds */
	if (reader->header.stringCount > 0) {
		size_t string_kinds_size = 0;
		RETURN_IF_ERROR (checked_count_size (reader->header.stringCount, sizeof (StringKind), &string_kinds_size, "String kind array is too large"));
		reader->string_kinds = (StringKind *)malloc (string_kinds_size);
		if (!reader->string_kinds) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate string kinds");
		}
	}

	/* Initialize all string kinds to STRING_KIND_STRING */
	for (u32 i = 0; i < reader->header.stringCount; i++) {
		reader->string_kinds[i] = STRING_KIND_STRING;
	}

	/* Read string kind entries (run-length encoded) */
	u32 string_index = 0;
	for (u32 i = 0; i < reader->header.stringKindCount; i++) {
		u32 entry;
		entry = r_buf_read_le32 (reader->file_buffer);

		u32 count, kind;

		/* Parse the entry based on version */
		if (reader->header.version >= 71) {
			count = entry & 0x7FFFFFFF; /* 31 bits */
			kind = (entry >> 31) & 0x1; /* 1 bit */
		} else {
			count = entry & 0x3FFFFFFF; /* 30 bits */
			kind = (entry >> 30) & 0x3; /* 2 bits */
		}

		/* Apply the string kind to the range */
		for (u32 j = 0; j < count && string_index < reader->header.stringCount; j++, string_index++) {
			reader->string_kinds[string_index] = (StringKind)kind;
		}
	}

	return SUCCESS_RESULT ();
}

/* Read identifier hashes */
Result _hbc_reader_read_identifier_hashes(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}

	hbc_debug_printf ("Reading identifier hashes at position %zu\n", r_buf_tell (reader->file_buffer));

	/* Sanity check on identifier count */
	if (reader->header.identifierCount > 1000000) { /* 1M limit */
		hbc_debug_printf ("Very large identifier count (%u), may be corrupted\n",
			reader->header.identifierCount);
		/* We'll still attempt to read, but we'll be cautious */
	}

	/* Check if we have enough data in the buffer */
	RETURN_IF_ERROR (align_over_padding (reader->file_buffer, 4));

	size_t bytes_needed = 0;
	RETURN_IF_ERROR (checked_count_size (reader->header.identifierCount, sizeof (u32), &bytes_needed, "Identifier hash table is too large"));
	if (!has_remaining_bytes (reader->file_buffer, bytes_needed)) {
		hbc_debug_printf ("File too small for %u identifiers, truncating\n",
			reader->header.identifierCount);
		/* Adjust the identifier count to what we can safely read */
		reader->header.identifierCount = (u32) (remaining_bytes (reader->file_buffer) / sizeof (u32));
	}

	/* If we have no identifiers to read, return success */
	if (reader->header.identifierCount == 0) {
		hbc_debug_printf ("No identifier hashes to read\n");
		reader->identifier_hashes = NULL;
		return SUCCESS_RESULT ();
	}

	/* Allocate identifier hashes */
	size_t identifier_hashes_size = 0;
	RETURN_IF_ERROR (checked_count_size (reader->header.identifierCount, sizeof (u32), &identifier_hashes_size, "Identifier hash table is too large"));
	reader->identifier_hashes = (u32 *)malloc (identifier_hashes_size);
	if (!reader->identifier_hashes) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate identifier hashes");
	}

	/* Read each identifier hash with explicit error handling */
	u32 successful_reads = 0;
	for (u32 i = 0; i < reader->header.identifierCount; i++) {
		/* Check if we have enough buffer */
		if (!has_remaining_bytes (reader->file_buffer, sizeof (u32))) {
			hbc_debug_printf ("Reached end of file after reading %u of %u identifier hashes\n",
				i,
				reader->header.identifierCount);
			/* Adjust count to what we read */
			reader->header.identifierCount = i;
			break;
		}

		reader->identifier_hashes[i] = r_buf_read_le32 (reader->file_buffer);
		successful_reads++;
	}

	hbc_debug_printf ("Successfully read %u identifier hashes\n", successful_reads);
	return SUCCESS_RESULT ();
}

/* Read string tables and string data */
Result _hbc_reader_read_string_tables(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}

	hbc_debug_printf ("Reading string tables at position %zu\n", r_buf_tell (reader->file_buffer));

	/* Check if the string count is reasonable */
	if (reader->header.stringCount > MAX_STRINGS) {
		hbc_debug_printf ("Warning: Large number of strings detected (%u). This may require significant memory.\n",
			reader->header.stringCount);
	}

	/* Handle case with no strings */
	if (reader->header.stringCount == 0) {
		fprintf (stderr, "No strings to read\n");
		reader->strings = NULL;
		reader->small_string_table = NULL;
		return SUCCESS_RESULT ();
	}

	/* Align buffer for small string table */
	Result result = align_over_padding (reader->file_buffer, 4);
	if (result.code != RESULT_SUCCESS) {
		fprintf (stderr, "Error aligning buffer for string tables: %s\n", result.error_message);
		return result;
	}

	size_t min_bytes_needed = 0;
	RETURN_IF_ERROR (checked_count_size (reader->header.stringCount, sizeof (u32), &min_bytes_needed, "Small string table is too large"));
	if (!has_remaining_bytes (reader->file_buffer, min_bytes_needed)) {
		fprintf (stderr, "Warning: File too small for %u strings, truncating\n", reader->header.stringCount);
		u32 max_strings = remaining_bytes (reader->file_buffer) / sizeof (u32);
		max_strings = (max_strings < MAX_STRINGS)? max_strings: MAX_STRINGS;
		reader->header.stringCount = max_strings;
	}
	if (reader->header.stringCount == 0) {
		fprintf (stderr, "No strings to read\n");
		reader->strings = NULL;
		reader->small_string_table = NULL;
		return SUCCESS_RESULT ();
	}

	/* Allocate small string table */
	size_t small_string_alloc_size = 0;
	RETURN_IF_ERROR (checked_count_size (reader->header.stringCount, sizeof (StringTableEntry), &small_string_alloc_size, "Small string table is too large"));
	reader->small_string_table = (StringTableEntry *)calloc (1, small_string_alloc_size);
	if (!reader->small_string_table) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate small string table");
	}

	/* Read each small string table entry */
	for (u32 i = 0; i < reader->header.stringCount; i++) {
		u32 entry;
		entry = r_buf_read_le32 (reader->file_buffer);

		/* Parse the entry based on version */
		if (reader->header.version >= 56) {
			// up to v96 at least
			reader->small_string_table[i].isUTF16 = entry & 0x1;
			reader->small_string_table[i].offset = (entry >> 1) & 0x7FFFFF; /* 23 bits */
			reader->small_string_table[i].length = (entry >> 24) & 0xFF; /* 8 bits */
		} else {
			reader->small_string_table[i].isUTF16 = entry & 0x1;
			reader->small_string_table[i].isIdentifier = (entry >> 1) & 0x1;
			reader->small_string_table[i].offset = (entry >> 2) & 0x3FFFFF; /* 22 bits */
			reader->small_string_table[i].length = (entry >> 24) & 0xFF; /* 8 bits */
		}
	}

	/* Align buffer for overflow string table */
	RETURN_IF_ERROR (align_over_padding (reader->file_buffer, 4));

	/* Allocate overflow string table if needed */
	if (reader->header.overflowStringCount > 0) {
		size_t overflow_table_size = 0;
		RETURN_IF_ERROR (require_counted_table (reader, reader->header.overflowStringCount, sizeof (OffsetLengthPair), &overflow_table_size, "Overflow string table is out of bounds"));
		reader->overflow_string_table = (OffsetLengthPair *)malloc (overflow_table_size);
		if (!reader->overflow_string_table) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate overflow string table");
		}

		uint32_t i;
		/* Read each overflow string table entry */
		for (i = 0; i < reader->header.overflowStringCount; i++) {
			reader->overflow_string_table[i].offset = r_buf_read_le32 (reader->file_buffer);
			reader->overflow_string_table[i].length = r_buf_read_le32 (reader->file_buffer);
		}
	}

	/* Align buffer for string storage */
	RETURN_IF_ERROR (align_over_padding (reader->file_buffer, 4));

	/* Record absolute file offset for the string storage area (for address printing) */
	reader->string_storage_file_offset = (u32)r_buf_tell (reader->file_buffer);

	/* Read the string storage */
	size_t string_storage_size = reader->header.stringStorageSize;
	size_t remaining = r_buf_size (reader->file_buffer) - r_buf_tell (reader->file_buffer);
	if (remaining < string_storage_size) {
		string_storage_size = remaining;
	} else if (remaining > string_storage_size) {
		/* If more remaining, perhaps the header size is wrong, use remaining if debug info offset is 0 */
		if (reader->header.debugInfoOffset == 0) {
			string_storage_size = remaining;
		}
	}
	u8 *string_storage = (u8 *)malloc (string_storage_size);
	if (!string_storage) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate string storage");
	}

	if ((size_t)r_buf_read (reader->file_buffer, string_storage, string_storage_size) != string_storage_size) {
		free (string_storage);
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to read string storage");
	}
	reader->string_table_storage = string_storage;
	reader->string_table_storage_size = string_storage_size;

	/* Allocate string array */
	size_t strings_size = 0;
	RETURN_IF_ERROR (checked_count_size (reader->header.stringCount, sizeof (char *), &strings_size, "String array is too large"));
	reader->strings = (char **)calloc (1, strings_size);
	if (!reader->strings) {
		free (string_storage);
		reader->string_table_storage = NULL;
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate string array");
	}

	/* Decode each string */
	for (u32 i = 0; i < reader->header.stringCount; i++) {
		u32 offset, length;
		bool is_utf16;

		/* Get string info */
		if (reader->small_string_table[i].length == 0xFF) {
			/* This is an overflow string */
			u32 overflow_index = reader->small_string_table[i].offset;
			if (overflow_index >= reader->header.overflowStringCount) {
				/* Invalid overflow index */
				reader->strings[i] = strdup ("");
				if (!reader->strings[i]) {
					free (string_storage);
					reader->string_table_storage = NULL;
					return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate empty string");
				}
				continue;
			}
			offset = reader->overflow_string_table[overflow_index].offset;
			length = reader->overflow_string_table[overflow_index].length;
			is_utf16 = reader->small_string_table[i].isUTF16;
		} else {
			/* This is a small string */
			offset = reader->small_string_table[i].offset;
			length = reader->small_string_table[i].length;
			is_utf16 = reader->small_string_table[i].isUTF16;
		}

		/* Overflow-safe bounds check via subtraction */
		const u32 bpc = is_utf16? 2: 1;
		if (offset > string_storage_size || length > (string_storage_size - offset) / bpc) {
			fprintf (stderr, "Warning: String %u offset/length out of bounds, treating as empty string\n", i);
			reader->strings[i] = strdup ("");
			if (!reader->strings[i]) {
				free (string_storage);
				reader->string_table_storage = NULL;
				return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate empty string");
			}
			continue;
		}

		size_t decoded_size = 0;
		RETURN_IF_ERROR (checked_count_size (length, is_utf16? 3: 1, &decoded_size, "Decoded string is too large"));
		if (decoded_size == SIZE_MAX) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Decoded string is too large");
		}
		char *str = (char *)malloc (decoded_size + 1);
		if (!str) {
			free (string_storage);
			reader->string_table_storage = NULL;
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate string");
		}

		/* Copy string data */
		if (is_utf16) {
			/* The final flag changed from little-endian to big-endian in ABI 115. */
#if R2_ABIVERSION >= 115
			int written = r_str_utf16_to_utf8 ((ut8 *)str, decoded_size + 1,
				string_storage + offset, length * 2, false);
#else
			int written = r_str_utf16_to_utf8 ((ut8 *)str, decoded_size + 1,
				string_storage + offset, length * 2, true);
#endif
			if (written < 0) {
				free (str);
				free (string_storage);
				reader->string_table_storage = NULL;
				return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Invalid UTF-16 string");
			}
		} else {
			/* ASCII string */
			memcpy (str, string_storage + offset, length);
			str[length] = '\0';
		}

		/* Store the string */
		reader->strings[i] = str;
	}

	/* Note: string_storage is owned by reader->string_table_storage and will be freed by _hbc_reader_cleanup */

	return SUCCESS_RESULT ();
}

/* Read arrays data */
Result _hbc_reader_read_arrays(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}

	hbc_debug_printf ("Reading arrays at position %zu\n", r_buf_tell (reader->file_buffer));
	if (reader->header.version >= 97) {
		reader->header.arrayBufferSize = reader->header.literalValueBufferSize;
		reader->header.objValueBufferSize = reader->header.literalValueBufferSize;
	}

	/* Sanity check on array buffer size */
	if (reader->header.arrayBufferSize > 100 * 1024 * 1024) { /* 100MB limit */
		hbc_debug_printf ("Warning: Very large array buffer size (%u bytes), might be corrupted\n",
			reader->header.arrayBufferSize);
		reader->header.arrayBufferSize = 0; /* Skip reading for safety */
		return SUCCESS_RESULT ();
	}

	/* Align buffer for array buffer */
	Result result = align_over_padding (reader->file_buffer, 4);
	if (result.code != RESULT_SUCCESS) {
		hbc_debug_printf ("Error aligning buffer for arrays: %s\n", result.error_message);
		reader->header.arrayBufferSize = 0;
		return SUCCESS_RESULT (); /* Continue with other sections */
	}

	/* Check if we have enough data for arrays */
	if (!has_remaining_bytes (reader->file_buffer, reader->header.arrayBufferSize)) {
		hbc_debug_printf ("Warning: Not enough data for array buffer (need %u bytes, have %zu)\n",
			reader->header.arrayBufferSize,
			remaining_bytes (reader->file_buffer));
		reader->header.arrayBufferSize = remaining_bytes (reader->file_buffer);

		/* If there's nothing to read, return */
		if (reader->header.arrayBufferSize <= 0) {
			reader->header.arrayBufferSize = 0;
			reader->arrays = NULL;
			return SUCCESS_RESULT ();
		}
	}

	/* Read array buffer */
	if (reader->header.arrayBufferSize > 0) {
		reader->arrays_paddr = (u32)r_buf_tell (reader->file_buffer);
		reader->arrays = (u8 *)malloc (reader->header.arrayBufferSize);
		if (!reader->arrays) {
			hbc_debug_printf ("Failed to allocate %u bytes for array buffer\n", reader->header.arrayBufferSize);
			reader->header.arrayBufferSize = 0;
			return SUCCESS_RESULT (); /* Continue with other sections */
		}

		if ((u32)r_buf_read (reader->file_buffer, reader->arrays, reader->header.arrayBufferSize) != reader->header.arrayBufferSize) {
			hbc_debug_printf ("Error reading array buffer\n");
			free (reader->arrays);
			reader->arrays = NULL;
			reader->header.arrayBufferSize = 0;
			return SUCCESS_RESULT (); /* Continue with other sections */
		}

		hbc_debug_printf ("Successfully read %u bytes of array data\n", reader->header.arrayBufferSize);
	}

	/* Handle object key buffer with safety checks */
	if (reader->header.objKeyBufferSize > 0) {
		/* Align buffer for object key buffer */
		Result key_align_result = align_over_padding (reader->file_buffer, 4);
		if (key_align_result.code != RESULT_SUCCESS) {
			fprintf (stderr, "Error aligning buffer for object keys: %s\n", key_align_result.error_message);
			reader->header.objKeyBufferSize = 0;
		} else if (!has_remaining_bytes (reader->file_buffer, reader->header.objKeyBufferSize)) {
			fprintf (stderr, "Warning: Not enough data for object key buffer (need %u bytes)\n", reader->header.objKeyBufferSize);
			reader->header.objKeyBufferSize = 0;
		} else {
			/* Safe to read object keys */
			reader->object_keys_paddr = (u32)r_buf_tell (reader->file_buffer);
			reader->object_keys = (u8 *)malloc (reader->header.objKeyBufferSize);
			if (!reader->object_keys) {
				fprintf (stderr, "Failed to allocate %u bytes for object key buffer\n", reader->header.objKeyBufferSize);
				reader->header.objKeyBufferSize = 0;
			} else {
				if ((u32)r_buf_read (reader->file_buffer, reader->object_keys, reader->header.objKeyBufferSize) != reader->header.objKeyBufferSize) {
					fprintf (stderr, "Error reading object key buffer\n");
					free (reader->object_keys);
					reader->object_keys = NULL;
					reader->header.objKeyBufferSize = 0;
				}
			}
		}
	}

	if (reader->header.version >= 97) {
		if (reader->header.objShapeTableCount > 0) {
			Result shape_align_result = align_over_padding (reader->file_buffer, 4);
			if (shape_align_result.code != RESULT_SUCCESS) {
				fprintf (stderr, "Error aligning buffer for object shapes: %s\n", shape_align_result.error_message);
				reader->header.objShapeTableCount = 0;
			} else {
				size_t shape_table_size = 0;
				if (require_counted_table (reader, reader->header.objShapeTableCount, sizeof (ShapeTableEntry), &shape_table_size, "Object shape table is out of bounds").code != RESULT_SUCCESS) {
					fprintf (stderr, "Warning: Not enough data for object shape table (need %zu bytes)\n", shape_table_size);
					reader->header.objShapeTableCount = 0;
				} else {
					reader->object_shapes = (ShapeTableEntry *)calloc (reader->header.objShapeTableCount, sizeof (ShapeTableEntry));
					if (!reader->object_shapes) {
						return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate object shape table");
					}
					for (u32 i = 0; i < reader->header.objShapeTableCount; i++) {
						reader->object_shapes[i].key_buffer_offset = r_buf_read_le32 (reader->file_buffer);
						reader->object_shapes[i].prop_count = r_buf_read_le32 (reader->file_buffer);
					}
					reader->object_shape_count = reader->header.objShapeTableCount;
				}
			}
		}
		/* Arrays and object values share the literal buffer even without shapes. */
		reader->literal_values = reader->arrays;
		reader->object_values = reader->arrays;
		reader->object_values_paddr = reader->arrays_paddr;
		return SUCCESS_RESULT ();
	}

	/* Handle object value buffer with safety checks */
	if (reader->header.objValueBufferSize > 0) {
		/* Align buffer for object value buffer */
		Result val_align_result = align_over_padding (reader->file_buffer, 4);
		if (val_align_result.code != RESULT_SUCCESS) {
			fprintf (stderr, "Error aligning buffer for object values: %s\n", val_align_result.error_message);
			reader->header.objValueBufferSize = 0;
		} else if (!has_remaining_bytes (reader->file_buffer, reader->header.objValueBufferSize)) {
			fprintf (stderr, "Warning: Not enough data for object value buffer (need %u bytes)\n", reader->header.objValueBufferSize);
			reader->header.objValueBufferSize = 0;
		} else {
			/* Safe to read object values */
			reader->object_values_paddr = (u32)r_buf_tell (reader->file_buffer);
			reader->object_values = (u8 *)malloc (reader->header.objValueBufferSize);
			if (!reader->object_values) {
				fprintf (stderr, "Failed to allocate %u bytes for object value buffer\n", reader->header.objValueBufferSize);
				reader->header.objValueBufferSize = 0;
			} else {
				if ((u32)r_buf_read (reader->file_buffer, reader->object_values, reader->header.objValueBufferSize) != reader->header.objValueBufferSize) {
					fprintf (stderr, "Error reading object value buffer\n");
					free (reader->object_values);
					reader->object_values = NULL;
					reader->header.objValueBufferSize = 0;
				}
			}
		}
	}

	return SUCCESS_RESULT ();
}

/* Read big integers */
Result _hbc_reader_read_bigints(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}

	hbc_debug_printf ("Reading BigInts at position %zu\n", r_buf_tell (reader->file_buffer));

	/* Skip if not present in this version */
	if (reader->header.version < 87) {
		hbc_debug_printf ("BigInt not supported in this bytecode version\n");
		return SUCCESS_RESULT ();
	}

	/* Validate BigInt count */
	if (reader->header.bigIntCount > 100000) { /* Arbitrary reasonable limit */
		hbc_debug_printf ("Warning: Very large BigInt count (%u), might be invalid\n",
			reader->header.bigIntCount);
		reader->header.bigIntCount = 0;
		reader->header.bigIntStorageSize = 0;
		return SUCCESS_RESULT ();
	}

	/* Try to align buffer with safety check */
	Result align_result = align_over_padding (reader->file_buffer, 4);
	if (align_result.code != RESULT_SUCCESS) {
		hbc_debug_printf ("Warning: Failed to align buffer for BigInts: %s\n", align_result.error_message);
		reader->header.bigIntCount = 0;
		reader->header.bigIntStorageSize = 0;
		return SUCCESS_RESULT ();
	}

	/* Check if there's anything to read */
	if (reader->header.bigIntCount == 0 || reader->header.bigIntStorageSize == 0) {
		hbc_debug_printf ("No BigInts to read\n");
		reader->bigint_values = NULL;
		reader->bigint_count = 0;
		return SUCCESS_RESULT ();
	}

	/* Check if there's enough data for the BigInt table */
	size_t bigint_table_size = 0;
	if (require_counted_table (reader, reader->header.bigIntCount, sizeof (OffsetLengthPair), &bigint_table_size, "BigInt table is out of bounds").code != RESULT_SUCCESS) {
		hbc_debug_printf ("Warning: Not enough data for BigInt table (need %zu bytes)\n", bigint_table_size);
		reader->header.bigIntCount = 0;
		reader->header.bigIntStorageSize = 0;
		return SUCCESS_RESULT ();
	}

	/* Allocate BigInt table */
	OffsetLengthPair *bigint_table = NULL;
	if (reader->header.bigIntCount > 0) {
		bigint_table = (OffsetLengthPair *)malloc (bigint_table_size);
		if (!bigint_table) {
			fprintf (stderr, "Failed to allocate %zu bytes for BigInt table\n", bigint_table_size);
			reader->header.bigIntCount = 0;
			reader->header.bigIntStorageSize = 0;
			return SUCCESS_RESULT ();
		}

		/* Read BigInt table entries with safety checks */
		bool read_error = false;
		for (u32 i = 0; i < reader->header.bigIntCount; i++) {
			/* Ensure there's enough buffer for two u32s */
			if (!has_remaining_bytes (reader->file_buffer, 8)) {
				fprintf (stderr, "Reached end of buffer while reading BigInt table entry %u\n", i);
				reader->header.bigIntCount = i; /* Truncate to what we've read */
				read_error = true;
				break;
			}

			bigint_table[i].offset = r_buf_read_le32 (reader->file_buffer);
			bigint_table[i].length = r_buf_read_le32 (reader->file_buffer);
		}

		if (read_error) {
			free (bigint_table);
			return SUCCESS_RESULT ();
		}
	}

	/* Align buffer for BigInt storage */
	Result storage_align_result = align_over_padding (reader->file_buffer, 4);
	if (storage_align_result.code != RESULT_SUCCESS) {
		fprintf (stderr, "Warning: Failed to align buffer for BigInt storage: %s\n", storage_align_result.error_message);
		free (bigint_table);
		reader->header.bigIntCount = 0;
		reader->header.bigIntStorageSize = 0;
		return SUCCESS_RESULT ();
	}

	/* Check if there's enough data for BigInt storage */
	if (!has_remaining_bytes (reader->file_buffer, reader->header.bigIntStorageSize)) {
		fprintf (stderr, "Warning: Not enough data for BigInt storage (need %u bytes)\n", reader->header.bigIntStorageSize);
		free (bigint_table);
		reader->header.bigIntCount = 0;
		reader->header.bigIntStorageSize = 0;
		return SUCCESS_RESULT ();
	}

	/* Read BigInt storage */
	u8 *bigint_storage = NULL;
	if (reader->header.bigIntStorageSize > 0) {
		bigint_storage = (u8 *)malloc (reader->header.bigIntStorageSize);
		if (!bigint_storage) {
			fprintf (stderr, "Failed to allocate %u bytes for BigInt storage\n", reader->header.bigIntStorageSize);
			free (bigint_table);
			reader->header.bigIntCount = 0;
			reader->header.bigIntStorageSize = 0;
			return SUCCESS_RESULT ();
		}

		if ((u32)r_buf_read (reader->file_buffer, bigint_storage, reader->header.bigIntStorageSize) != reader->header.bigIntStorageSize) {
			fprintf (stderr, "Error reading BigInt storage\n");
			free (bigint_table);
			free (bigint_storage);
			reader->header.bigIntCount = 0;
			reader->header.bigIntStorageSize = 0;
			return SUCCESS_RESULT ();
		}

		fprintf (stderr, "Successfully read %u bytes of BigInt storage\n", reader->header.bigIntStorageSize);
	}

	/* Allocate BigInt values */
	reader->bigint_values = (i64 *)calloc (reader->header.bigIntCount, sizeof (i64));
	if (!reader->bigint_values) {
		fprintf (stderr, "Failed to allocate BigInt values array\n");
		free (bigint_table);
		free (bigint_storage);
		reader->header.bigIntCount = 0;
		reader->header.bigIntStorageSize = 0;
		return SUCCESS_RESULT ();
	}

	/* Parse BigInt values with safety checks */
	for (u32 i = 0; i < reader->header.bigIntCount; i++) {
		u32 offset = bigint_table[i].offset;
		u32 length = bigint_table[i].length;

		/* Overflow-safe bounds check via subtraction */
		if (offset > reader->header.bigIntStorageSize || length > reader->header.bigIntStorageSize - offset) {
			fprintf (stderr, "Warning: BigInt %u has invalid offset/length (%u+%u exceeds %u)\n", i, offset, length, reader->header.bigIntStorageSize);
			/* Use zero for this value */
			reader->bigint_values[i] = 0;
			continue;
		}

		/* Make sure the length is reasonable */
		if (length > sizeof (i64)) {
			fprintf (stderr, "Warning: BigInt %u has excessive length (%u), truncating\n", i, length);
			length = sizeof (i64);
		}

		/* Read the BigInt */
		i64 value = 0;
		for (u32 j = 0; j < length; j++) {
			value |= ((i64)bigint_storage[offset + j]) << (j * 8);
		}
		reader->bigint_values[i] = value;
	}

	reader->bigint_count = reader->header.bigIntCount;
	hbc_debug_printf ("Successfully processed %zu BigInt values\n", reader->bigint_count);

	/* Free temporary storage */
	free (bigint_table);
	free (bigint_storage);

	return SUCCESS_RESULT ();
}

/* Read regular expressions */
Result _hbc_reader_read_regexp(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}

	hbc_debug_printf ("Reading RegExp data at position %zu\n", r_buf_tell (reader->file_buffer));

	/* Validate regexp count and storage size */
	if (reader->header.regExpCount > 100000) { /* Arbitrary limit */
		hbc_debug_printf ("Warning: Very large RegExp count (%u), may be corrupted\n",
			reader->header.regExpCount);
		reader->header.regExpCount = 0;
		reader->header.regExpStorageSize = 0;
		return SUCCESS_RESULT ();
	}

	if (reader->header.regExpStorageSize > 100 * 1024 * 1024) { /* 100MB limit */
		hbc_debug_printf ("Warning: Very large RegExp storage size (%u bytes), may be corrupted\n",
			reader->header.regExpStorageSize);
		reader->header.regExpCount = 0;
		reader->header.regExpStorageSize = 0;
		return SUCCESS_RESULT ();
	}

	/* Align buffer with error handling */
	Result align_result = align_over_padding (reader->file_buffer, 4);
	if (align_result.code != RESULT_SUCCESS) {
		hbc_debug_printf ("Warning: Failed to align buffer for RegExp table: %s\n", align_result.error_message);
		reader->header.regExpCount = 0;
		reader->header.regExpStorageSize = 0;
		return SUCCESS_RESULT ();
	}

	/* Check if anything to read */
	if (reader->header.regExpCount == 0 || reader->header.regExpStorageSize == 0) {
		hbc_debug_printf ("No RegExp data to read\n");
		reader->regexp_table = NULL;
		reader->regexp_storage = NULL;
		reader->regexp_storage_size = 0;
		return SUCCESS_RESULT ();
	}

	/* Check if we have enough data for the table */
	size_t table_size = 0;
	if (require_counted_table (reader, reader->header.regExpCount, sizeof (OffsetLengthPair), &table_size, "RegExp table is out of bounds").code != RESULT_SUCCESS) {
		hbc_debug_printf ("Warning: Not enough data for RegExp table (need %zu bytes)\n", table_size);
		reader->header.regExpCount = 0;
		reader->header.regExpStorageSize = 0;
		return SUCCESS_RESULT ();
	}

	/* Allocate regexp table */
	if (reader->header.regExpCount > 0) {
		reader->regexp_table = (OffsetLengthPair *)malloc (table_size);
		if (!reader->regexp_table) {
			hbc_debug_printf ("Failed to allocate %zu bytes for RegExp table\n", table_size);
			reader->header.regExpCount = 0;
			reader->header.regExpStorageSize = 0;
			return SUCCESS_RESULT ();
		}

		/* Read regexp table entries with safety checks */
		bool read_error = false;
		for (u32 i = 0; i < reader->header.regExpCount; i++) {
			/* Make sure there's enough data */
			if (!has_remaining_bytes (reader->file_buffer, 8)) {
				hbc_debug_printf ("Reached end of file while reading RegExp table entry %u\n", i);
				reader->header.regExpCount = i;
				read_error = true;
				break;
			}

			reader->regexp_table[i].offset = r_buf_read_le32 (reader->file_buffer);
			reader->regexp_table[i].length = r_buf_read_le32 (reader->file_buffer);
		}

		if (read_error) {
			return SUCCESS_RESULT ();
		}
	}

	/* Align buffer for regexp storage with safety check */
	Result storage_align_result = align_over_padding (reader->file_buffer, 4);
	if (storage_align_result.code != RESULT_SUCCESS) {
		hbc_debug_printf ("Warning: Failed to align buffer for RegExp storage: %s\n",
			storage_align_result.error_message);
		reader->header.regExpStorageSize = 0;
		return SUCCESS_RESULT ();
	}

	/* Check if enough data for storage */
	if (!has_remaining_bytes (reader->file_buffer, reader->header.regExpStorageSize)) {
		hbc_debug_printf ("Warning: Not enough data for RegExp storage (need %u bytes)\n",
			reader->header.regExpStorageSize);
		reader->header.regExpStorageSize = remaining_bytes (reader->file_buffer);
		if (reader->header.regExpStorageSize <= 0) {
			reader->header.regExpStorageSize = 0;
			return SUCCESS_RESULT ();
		}
	}

	/* Read regexp storage */
	if (reader->header.regExpStorageSize > 0) {
		reader->regexp_storage = (u8 *)malloc (reader->header.regExpStorageSize);
		if (!reader->regexp_storage) {
			hbc_debug_printf ("Failed to allocate %u bytes for RegExp storage\n",
				reader->header.regExpStorageSize);
			reader->header.regExpStorageSize = 0;
			return SUCCESS_RESULT ();
		}

		if ((u32)r_buf_read (reader->file_buffer, reader->regexp_storage, reader->header.regExpStorageSize) != reader->header.regExpStorageSize) {
			hbc_debug_printf ("Error reading RegExp storage\n");
			free (reader->regexp_storage);
			reader->regexp_storage = NULL;
			reader->header.regExpStorageSize = 0;
			return SUCCESS_RESULT ();
		}

		reader->regexp_storage_size = reader->header.regExpStorageSize;
		hbc_debug_printf ("Successfully read %u bytes of RegExp storage\n", reader->header.regExpStorageSize);
	}

	return SUCCESS_RESULT ();
}

/* Read CommonJS modules */
Result _hbc_reader_read_cjs_modules(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}

	/* Align buffer */
	RETURN_IF_ERROR (align_over_padding (reader->file_buffer, 4));

	if (reader->header.cjsModuleCount > 0) {
		if (reader->header.cjsModulesStaticallyResolved && reader->header.version < 77) {
			/* Old format: just module IDs */
			size_t table_size = 0;
			RETURN_IF_ERROR (require_counted_table (reader, reader->header.cjsModuleCount, sizeof (u32), &table_size, "CJS module table is out of bounds"));
			reader->cjs_module_ids = (u32 *)malloc (table_size);
			if (!reader->cjs_module_ids) {
				return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate CJS module IDs");
			}

			for (u32 i = 0; i < reader->header.cjsModuleCount; i++) {
				reader->cjs_module_ids[i] = r_buf_read_le32 (reader->file_buffer);
			}
		} else {
			/* New format: symbol-offset pairs */
			size_t table_size = 0;
			RETURN_IF_ERROR (require_counted_table (reader, reader->header.cjsModuleCount, sizeof (SymbolOffsetPair), &table_size, "CJS module table is out of bounds"));
			reader->cjs_modules = (SymbolOffsetPair *)malloc (table_size);
			if (!reader->cjs_modules) {
				return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate CJS modules");
			}

			for (u32 i = 0; i < reader->header.cjsModuleCount; i++) {
				reader->cjs_modules[i].symbol_id = r_buf_read_le32 (reader->file_buffer);
				reader->cjs_modules[i].offset = r_buf_read_le32 (reader->file_buffer);
			}
		}
	}

	return SUCCESS_RESULT ();
}

/* Read function sources */
Result _hbc_reader_read_function_sources(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}

	/* Skip if not present in this version */
	if (reader->header.version < 84) {
		return SUCCESS_RESULT ();
	}

	/* Align buffer */
	RETURN_IF_ERROR (align_over_padding (reader->file_buffer, 4));

	/* Allocate function sources */
	if (reader->header.functionSourceCount > 0) {
		size_t table_size = 0;
		RETURN_IF_ERROR (require_counted_table (reader, reader->header.functionSourceCount, sizeof (FunctionSourceEntry), &table_size, "Function source table is out of bounds"));
		reader->function_sources = (FunctionSourceEntry *)malloc (table_size);
		if (!reader->function_sources) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate function sources");
		}

		/* Read function source entries */
		for (u32 i = 0; i < reader->header.functionSourceCount; i++) {
			reader->function_sources[i].function_id = r_buf_read_le32 (reader->file_buffer);
			reader->function_sources[i].string_id = r_buf_read_le32 (reader->file_buffer);
		}

		reader->function_source_count = reader->header.functionSourceCount;
	}

	return SUCCESS_RESULT ();
}

/* Size of the on-disk DebugInfoHeader block, in bytes. */
static u32 debug_info_header_bytes(u32 version) {
	/* v<91: 5 u32s (filename_count, filename_storage_size, file_region_count,
	 * scope_desc_data_offset, debug_data_size).
	 * v>=91: 7 u32s (adds textified_data_offset, string_table_offset). */
	return (version >= 91? 7u: 5u) * sizeof (u32);
}

/* Read just the DebugInfoHeader fields (no storage blobs, no allocations).
 * Cheap enough to run eagerly at load time so "has source lines" is knowable
 * without committing to a full debug-info parse. Idempotent. */
Result _hbc_reader_read_debug_info_header(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}
	if (reader->debug_info_header_loaded) {
		return SUCCESS_RESULT ();
	}
	if (reader->header.debugInfoOffset == 0) {
		reader->debug_info_header_loaded = true;
		return SUCCESS_RESULT ();
	}

	u32 header_size = debug_info_header_bytes (reader->header.version);
	if ((size_t)reader->header.debugInfoOffset > r_buf_size (reader->file_buffer) ||
		header_size > r_buf_size (reader->file_buffer) - reader->header.debugInfoOffset) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_FORMAT, "Debug info header is out of bounds");
	}
	if (r_buf_seek (reader->file_buffer, (st64) (reader->header.debugInfoOffset), R_BUF_SET) < 0) {
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to seek buffer");
	}

	reader->debug_info_header.filename_count = r_buf_read_le32 (reader->file_buffer);
	reader->debug_info_header.filename_storage_size = r_buf_read_le32 (reader->file_buffer);
	reader->debug_info_header.file_region_count = r_buf_read_le32 (reader->file_buffer);
	reader->debug_info_header.scope_desc_data_offset = r_buf_read_le32 (reader->file_buffer);

	if (reader->header.version >= 91) {
		reader->debug_info_header.textified_data_offset = r_buf_read_le32 (reader->file_buffer);
		reader->debug_info_header.string_table_offset = r_buf_read_le32 (reader->file_buffer);
	}

	reader->debug_info_header.debug_data_size = r_buf_read_le32 (reader->file_buffer);

	reader->debug_info_header_loaded = true;
	return SUCCESS_RESULT ();
}

/* Read the full debug-info body (filenames, file regions, sources/scope/
 * textified/string-table storage blobs). Builds on the cheap header parse.
 * Idempotent: subsequent calls after a successful load are no-ops. */
Result _hbc_reader_read_debug_info(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}
	if (reader->debug_info_loaded) {
		return SUCCESS_RESULT ();
	}
	RETURN_IF_ERROR (_hbc_reader_read_debug_info_header (reader));
	if (reader->header.debugInfoOffset == 0) {
		reader->debug_info_loaded = true;
		return SUCCESS_RESULT ();
	}

	/* Seek past the already-parsed header to the start of the body. */
	const size_t debug_body_pos = (size_t)reader->header.debugInfoOffset + debug_info_header_bytes (reader->header.version);
	if (r_buf_seek (reader->file_buffer, (st64) (debug_body_pos), R_BUF_SET) < 0) {
		return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to seek buffer");
	}

	/* Allocate debug string table */
	if (reader->debug_info_header.filename_count > 0) {
		size_t table_size = 0;
		RETURN_IF_ERROR (require_counted_table (reader, reader->debug_info_header.filename_count, sizeof (OffsetLengthPair), &table_size, "Debug string table is out of bounds"));
		reader->debug_string_table = (OffsetLengthPair *)malloc (table_size);
		if (!reader->debug_string_table) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate debug string table");
		}

		/* Read debug string table entries */
		for (u32 i = 0; i < reader->debug_info_header.filename_count; i++) {
			reader->debug_string_table[i].offset = r_buf_read_le32 (reader->file_buffer);
			reader->debug_string_table[i].length = r_buf_read_le32 (reader->file_buffer);
		}
	}

	/* Read debug string storage */
	if (reader->debug_info_header.filename_storage_size > 0) {
		RETURN_IF_ERROR (require_remaining_bytes (reader, reader->debug_info_header.filename_storage_size, "Debug string storage is out of bounds"));
		reader->debug_string_storage = (u8 *)malloc (reader->debug_info_header.filename_storage_size);
		if (!reader->debug_string_storage) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate debug string storage");
		}

		if ((u32)r_buf_read (reader->file_buffer, reader->debug_string_storage, reader->debug_info_header.filename_storage_size) != reader->debug_info_header.filename_storage_size) {
			return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to read debug string storage");
		}
		reader->debug_string_storage_size = reader->debug_info_header.filename_storage_size;
	}

	/* Read debug file regions */
	if (reader->debug_info_header.file_region_count > 0) {
		size_t table_size = 0;
		RETURN_IF_ERROR (require_counted_table (reader, reader->debug_info_header.file_region_count, sizeof (DebugFileRegion), &table_size, "Debug file region table is out of bounds"));
		reader->debug_file_regions = (DebugFileRegion *)malloc (table_size);
		if (!reader->debug_file_regions) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate debug file regions");
		}

		/* Read debug file region entries */
		for (u32 i = 0; i < reader->debug_info_header.file_region_count; i++) {
			reader->debug_file_regions[i].from_address = r_buf_read_le32 (reader->file_buffer);
			reader->debug_file_regions[i].filename_id = r_buf_read_le32 (reader->file_buffer);
			reader->debug_file_regions[i].source_mapping_id = r_buf_read_le32 (reader->file_buffer);
		}

		reader->debug_file_region_count = reader->debug_info_header.file_region_count;
	}

	/* Read sources data */
	if (reader->header.version < 91) {
		if (reader->debug_info_header.scope_desc_data_offset > reader->debug_info_header.debug_data_size) {
			return ERROR_RESULT (RESULT_ERROR_INVALID_FORMAT, "Debug info offsets are out of order");
		}
		RETURN_IF_ERROR (require_remaining_bytes (reader, reader->debug_info_header.debug_data_size, "Debug data is out of bounds"));
		size_t sources_data_size = reader->debug_info_header.scope_desc_data_offset;
		reader->sources_data_storage = (u8 *)malloc (sources_data_size);
		if (!reader->sources_data_storage) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate sources data storage");
		}

		if ((size_t)r_buf_read (reader->file_buffer, reader->sources_data_storage, sources_data_size) != sources_data_size) {
			return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to read source data");
		}
		reader->sources_data_storage_size = sources_data_size;

		size_t scope_desc_data_size = reader->debug_info_header.debug_data_size - reader->debug_info_header.scope_desc_data_offset;
		reader->scope_desc_data_storage = (u8 *)malloc (scope_desc_data_size);
		if (!reader->scope_desc_data_storage) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate scope desc data storage");
		}

		if ((size_t)r_buf_read (reader->file_buffer, reader->scope_desc_data_storage, scope_desc_data_size) != scope_desc_data_size) {
			return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to read scope data");
		}
		reader->scope_desc_data_storage_size = scope_desc_data_size;
	} else {
		if (reader->debug_info_header.scope_desc_data_offset > reader->debug_info_header.textified_data_offset ||
			reader->debug_info_header.textified_data_offset > reader->debug_info_header.string_table_offset ||
			reader->debug_info_header.string_table_offset > reader->debug_info_header.debug_data_size) {
			return ERROR_RESULT (RESULT_ERROR_INVALID_FORMAT, "Debug info offsets are out of order");
		}
		RETURN_IF_ERROR (require_remaining_bytes (reader, reader->debug_info_header.debug_data_size, "Debug data is out of bounds"));
		size_t sources_data_size = reader->debug_info_header.scope_desc_data_offset;
		reader->sources_data_storage = (u8 *)malloc (sources_data_size);
		if (!reader->sources_data_storage) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate sources data storage");
		}

		if ((size_t)r_buf_read (reader->file_buffer, reader->sources_data_storage, sources_data_size) != sources_data_size) {
			return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to read source data");
		}
		reader->sources_data_storage_size = sources_data_size;

		size_t scope_desc_data_size = reader->debug_info_header.textified_data_offset - reader->debug_info_header.scope_desc_data_offset;
		reader->scope_desc_data_storage = (u8 *)malloc (scope_desc_data_size);
		if (!reader->scope_desc_data_storage) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate scope desc data storage");
		}

		if ((size_t)r_buf_read (reader->file_buffer, reader->scope_desc_data_storage, scope_desc_data_size) != scope_desc_data_size) {
			return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to read scope data");
		}
		reader->scope_desc_data_storage_size = scope_desc_data_size;

		size_t textified_data_size = reader->debug_info_header.string_table_offset - reader->debug_info_header.textified_data_offset;
		reader->textified_data_storage = (u8 *)malloc (textified_data_size);
		if (!reader->textified_data_storage) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate textified data storage");
		}

		if ((size_t)r_buf_read (reader->file_buffer, reader->textified_data_storage, textified_data_size) != textified_data_size) {
			return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to read textified data");
		}
		reader->textified_data_storage_size = textified_data_size;

		size_t string_table_size = reader->debug_info_header.debug_data_size - reader->debug_info_header.string_table_offset;
		reader->string_table_storage = (u8 *)malloc (string_table_size);
		if (!reader->string_table_storage) {
			return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate string table storage");
		}

		if ((size_t)r_buf_read (reader->file_buffer, reader->string_table_storage, string_table_size) != string_table_size) {
			return ERROR_RESULT (RESULT_ERROR_PARSING_FAILED, "Failed to read string table data");
		}
		reader->string_table_storage_size = string_table_size;
	}

	reader->debug_info_loaded = true;
	return SUCCESS_RESULT ();
}

/* Robust implementation of function reading */
Result _hbc_reader_read_functions_robust(HBCReader *reader) {
	if (!reader) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Reader is NULL");
	}
	if (reader->header.version >= 97) {
		return hbc_reader_read_functions_modern_common (reader, false);
	}

	u32 max_functions_to_read = reader->header.functionCount;

	/* Log position info */
	hbc_debug_printf ("Reading functions at position %zu of %zu bytes.\n",
		r_buf_tell (reader->file_buffer),
		r_buf_size (reader->file_buffer));

	/* Align buffer */
	RETURN_IF_ERROR (align_over_padding (reader->file_buffer, 4));

	/* Calculate memory requirements */
	size_t function_headers_size = max_functions_to_read * sizeof (FunctionHeader);
	size_t exc_handlers_size = max_functions_to_read * sizeof (ExceptionHandlerList);
	size_t debug_offsets_size = max_functions_to_read * sizeof (DebugOffsets);

	/* Check for unreasonable memory requirements */
	size_t total_memory = function_headers_size + exc_handlers_size + debug_offsets_size;
	if (total_memory > 1024 * 1024 * 1024) { /* > 1GB */
		hbc_debug_printf ("Warning: Memory allocation for %u functions will require %.2f GB\n",
			max_functions_to_read,
			(double)total_memory / (1024 * 1024 * 1024));
	}

	/* Allocate memory for function data */
	reader->function_headers = (FunctionHeader *)calloc (max_functions_to_read, sizeof (FunctionHeader));
	if (!reader->function_headers) {
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate function headers");
	}

	reader->function_id_to_exc_handlers = (ExceptionHandlerList *)calloc (max_functions_to_read, sizeof (ExceptionHandlerList));
	if (!reader->function_id_to_exc_handlers) {
		free (reader->function_headers);
		reader->function_headers = NULL;
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate exception handler lists");
	}

	reader->function_id_to_debug_offsets = (DebugOffsets *)calloc (max_functions_to_read, sizeof (DebugOffsets));
	if (!reader->function_id_to_debug_offsets) {
		free (reader->function_headers);
		free (reader->function_id_to_exc_handlers);
		reader->function_headers = NULL;
		reader->function_id_to_exc_handlers = NULL;
		return ERROR_RESULT (RESULT_ERROR_MEMORY_ALLOCATION, "Failed to allocate debug offsets");
	}

	/* Track success count */
	u32 successful_functions = 0;

	/* Read each function header */
	for (u32 i = 0; i < max_functions_to_read; i++) {
		/* Safety check - ensure we have enough buffer for a function header (16 bytes) */
		if (!has_remaining_bytes (reader->file_buffer, 16)) {
			hbc_debug_printf ("Reached end of file after reading %u of %u functions\n",
				i,
				reader->header.functionCount);
			break; /* End reading if we reach end of buffer */
		}

		/* Track position in case we need to restore it */
		size_t start_position = r_buf_tell (reader->file_buffer);

		/* Read function header raw data with explicit error handling */
		u32 raw_data[4];

		for (int j = 0; j < 4; j++) {
			raw_data[j] = r_buf_read_le32 (reader->file_buffer);
		}

		/* Debug: dump first header raw data to validate bit layout */
		if (i == 0) {
			hbc_debug_printf ("Func0 raw: %08x %08x %08x %08x\n", raw_data[0], raw_data[1], raw_data[2], raw_data[3]);
		}

		/* Process function header data */
		FunctionHeader *header = &reader->function_headers[i];

		/* Extract fields from raw data (small header) */
		const u32 small_offset = raw_data[0] & 0x1FFFFFF; /* 25 bits */
		const u32 small_paramCount = (raw_data[0] >> 25) & 0x7F; /* 7 bits */
		const u32 small_bytecodeSizeInBytes = raw_data[1] & 0x7FFF; /* 15 bits */
		const u32 small_functionName = (raw_data[1] >> 15) & 0x1FFFF; /* 17 bits */
		const u32 small_infoOffset = raw_data[2] & 0x1FFFFFF; /* 25 bits */
		const u32 small_frameSize = (raw_data[2] >> 25) & 0x7F; /* 7 bits */
		const u8 small_environmentSize = (u8) (raw_data[3] & 0xFF);
		const u8 small_highestReadCacheIndex = (u8) ((raw_data[3] >> 8) & 0xFF);
		const u8 small_highestWriteCacheIndex = (u8) ((raw_data[3] >> 16) & 0xFF);

		/* Initialize header with small header values */
		header->offset = small_offset;
		header->paramCount = small_paramCount;
		header->bytecodeSizeInBytes = small_bytecodeSizeInBytes;
		header->functionName = small_functionName;
		header->infoOffset = small_infoOffset;
		header->frameSize = small_frameSize;
		header->environmentSize = small_environmentSize;
		header->highestReadCacheIndex = small_highestReadCacheIndex;
		header->highestWriteCacheIndex = small_highestWriteCacheIndex;
		unpack_function_flags (header, (u8) (raw_data[3] >> 24));

		/* Try to read large header if needed and override values */
		if (header->overflowed || small_bytecodeSizeInBytes == 0) {
			const u32 large_header_offset = (small_infoOffset << 16) | small_offset;
			if ((ut64)large_header_offset + 30 <= r_buf_size (reader->file_buffer)) {
				r_buf_seek (reader->file_buffer, large_header_offset, R_BUF_SET);
				LargeFunctionHeader large_header = { 0 };
				large_header.offset = r_buf_read_le32 (reader->file_buffer);
				large_header.paramCount = r_buf_read_le32 (reader->file_buffer);
				large_header.bytecodeSizeInBytes = r_buf_read_le32 (reader->file_buffer);
				large_header.functionName = r_buf_read_le32 (reader->file_buffer);
				large_header.infoOffset = r_buf_read_le32 (reader->file_buffer);
				large_header.frameSize = r_buf_read_le32 (reader->file_buffer);
				large_header.environmentSize = r_buf_read_le32 (reader->file_buffer);
				large_header.highestReadCacheIndex = r_buf_read8 (reader->file_buffer);
				large_header.highestWriteCacheIndex = r_buf_read8 (reader->file_buffer);
				u8 flags = r_buf_read8 (reader->file_buffer);
				header->offset = large_header.offset;
				header->paramCount = large_header.paramCount;
				header->bytecodeSizeInBytes = large_header.bytecodeSizeInBytes;
				header->functionName = large_header.functionName;
				header->infoOffset = large_header.infoOffset;
				header->frameSize = large_header.frameSize;
				header->environmentSize = (u8)large_header.environmentSize;
				header->highestReadCacheIndex = large_header.highestReadCacheIndex;
				header->highestWriteCacheIndex = large_header.highestWriteCacheIndex;
				unpack_function_flags (header, flags);
			}
		}

		/* Always restore to next small header position */
		if (start_position + 16 > r_buf_size (reader->file_buffer)) {
			break;
		}
		r_buf_seek (reader->file_buffer, start_position + 16, R_BUF_SET);

		/* Validation - check for unreasonable values */
		if (header->bytecodeSizeInBytes > 10 * 1024 * 1024) { /* > 10MB */
			hbc_debug_printf ("Warning: Function %u has very large bytecode: %u bytes\n",
				i,
				header->bytecodeSizeInBytes);
		}

		if (header->offset >= r_buf_size (reader->file_buffer)) {
			hbc_debug_printf ("Error: Function %u offset (%u) exceeds file size\n",
				i,
				header->offset);
			continue; /* Skip this function */
		}

		/* For robustness, we don't load bytecode here */
		header->bytecode = NULL;

		if (header->hasExceptionHandler) {
			Result eh_res = read_exception_handlers (reader, i, header->infoOffset);
			if (eh_res.code != RESULT_SUCCESS) {
				hbc_debug_printf ("Warning: Skipping exception handlers for function %u: %s\n", i, eh_res.error_message);
			}
		}

		successful_functions++;

		/* Ensure position is at next small header (16 bytes per entry) */
		if (start_position + 16 > r_buf_size (reader->file_buffer)) {
			break;
		}
		r_buf_seek (reader->file_buffer, start_position + 16, R_BUF_SET);
	}

	/* Adjust function count to what we actually read */
	reader->header.functionCount = successful_functions;
	hbc_debug_printf ("Successfully read %u function headers\n", successful_functions);

	return SUCCESS_RESULT ();
}

/* Read the entire file */
Result _hbc_reader_read_whole_file(HBCReader *reader, const char *filename) {
	if (!reader || !filename) {
		return ERROR_RESULT (RESULT_ERROR_INVALID_ARGUMENT, "Invalid arguments for _hbc_reader_read_whole_file");
	}

	/* Initialize reader */
	RETURN_IF_ERROR (_hbc_reader_init (reader));

	/* Read file into buffer */
	Result result = _hbc_reader_read_file (reader, filename);
	if (result.code != RESULT_SUCCESS) {
		fprintf (stderr, "Error reading file: %s\n", result.error_message);
		return result;
	}

	/* Read header */
	result = _hbc_reader_read_header (reader);
	if (result.code != RESULT_SUCCESS) {
#if 0
		fprintf (stderr, "Error reading header: %s\n", result.error_message);
#endif
		return result;
	}

	hbc_debug_printf ("Read header successfully. Version: %u, Function count: %u, String count: %u\n",
		reader->header.version,
		reader->header.functionCount,
		reader->header.stringCount);

	/* Read functions using the robust implementation */
	result = _hbc_reader_read_functions_robust (reader);
	if (result.code != RESULT_SUCCESS) {
		fprintf (stderr, "Error reading functions: %s\n", result.error_message);
		return result;
	}

	/* Continue with the rest of the file parsing */

	/* Read string kinds */
	result = _hbc_reader_read_string_kinds (reader);
	if (result.code != RESULT_SUCCESS) {
		fprintf (stderr, "Error reading string kinds: %s\n", result.error_message);
		return result;
	}

	/* Read identifier hashes */
	result = _hbc_reader_read_identifier_hashes (reader);
	if (result.code != RESULT_SUCCESS) {
		fprintf (stderr, "Error reading identifier hashes: %s\n", result.error_message);
		return result;
	}

	/* Read string tables */
	result = _hbc_reader_read_string_tables (reader);
	if (result.code != RESULT_SUCCESS) {
		fprintf (stderr, "Error reading string tables: %s\n", result.error_message);
		return result;
	}

	hbc_debug_printf ("Read strings successfully.\n");

	/* Read arrays */
	result = _hbc_reader_read_arrays (reader);
	if (result.code != RESULT_SUCCESS) {
		fprintf (stderr, "Error reading arrays: %s\n", result.error_message);
		return result;
	}

	/* Read BigInts if present */
	if (reader->header.version >= 87) {
		result = _hbc_reader_read_bigints (reader);
		if (result.code != RESULT_SUCCESS) {
			fprintf (stderr, "Error reading BigInts: %s\n", result.error_message);
			return result;
		}
	}

	/* Read RegExps */
	result = _hbc_reader_read_regexp (reader);
	if (result.code != RESULT_SUCCESS) {
		fprintf (stderr, "Error reading RegExp: %s\n", result.error_message);
		return result;
	}

	/* Read CJS modules */
	result = _hbc_reader_read_cjs_modules (reader);
	if (result.code != RESULT_SUCCESS) {
		fprintf (stderr, "Error reading CJS modules: %s\n", result.error_message);
		return result;
	}

	/* Read function sources if present */
	if (reader->header.version >= 84) {
		result = _hbc_reader_read_function_sources (reader);
		if (result.code != RESULT_SUCCESS) {
			fprintf (stderr, "Error reading function sources: %s\n", result.error_message);
			return result;
		}
	}

	/* Read only the DebugInfoHeader eagerly (cheap). The body is parsed lazily
	 * via _hbc_reader_read_debug_info () on first API use. */
	result = _hbc_reader_read_debug_info_header (reader);
	if (result.code != RESULT_SUCCESS) {
		fprintf (stderr, "Error reading debug info header: %s\n", result.error_message);
		return result;
	}

	hbc_debug_printf ("Read %u functions successfully.\n", reader->header.functionCount);

	return SUCCESS_RESULT ();
}

/* Convert StringKind to string */
const char *_hbc_string_kind_to_string(StringKind kind) {
	switch (kind) {
	case STRING_KIND_STRING:
		return "String";
	case STRING_KIND_IDENTIFIER:
		return "Identifier";
	case STRING_KIND_PREDEFINED:
		return "Predefined";
	default:
		return "Unknown";
	}
}

/* Temporary implementation of _hbc_get_bytecode_module until we implement the opcodes */
BytecodeModule *_hbc_get_bytecode_module(u32 bytecode_version) {
	/* This is a placeholder that will be replaced with actual implementation */
	static BytecodeModule dummy_module = { 0 };
	dummy_module.version = bytecode_version;
	return &dummy_module;
}
