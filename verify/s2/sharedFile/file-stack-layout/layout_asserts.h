// S2 layout asserts for the reconstructed file stack (D3).
//
// Target-derived values (SwgClient_r 0.0.119.798):
//   - sizeof from the MemoryBlockManager element-size argument in each
//     class's install() (the pooled-allocator element size == sizeof).
//   - member offsets from the decompiled constructors/accessors.
//
// Compile into the Win32 harness (or any 32-bit build of the reconstructed
// units) and let the static_asserts fire. All values are little-endian x86.

#ifndef RECOMP_VERIFY_FILE_STACK_LAYOUT_H
#define RECOMP_VERIFY_FILE_STACK_LAYOUT_H

#include <cstddef>

#include "fileInterface/AbstractFile.h"
#include "fileInterface/StdioFile.h"
#include "sharedFile/MemoryFile.h"
#include "sharedFile/ZlibFile.h"
#include "sharedFile/FileStreamerFile.h"
#include "sharedCompression/Compressor.h"
#include "sharedCompression/ZlibCompressor.h"

// ----------------------------------------------------------------------
// sizeof (from install() element-size arguments)
// ----------------------------------------------------------------------
static_assert(sizeof(MemoryFile)       == 0x14, "MemoryFile layout");       // 0x00A9B310
static_assert(sizeof(ZlibFile)         == 0x1c, "ZlibFile layout");         // 0x00A9AEE0
static_assert(sizeof(FileStreamerFile) == 0x1c, "FileStreamerFile layout"); // 0x00A9B820

// AbstractFile: vptr + m_priority (PriorityType = int).
static_assert(sizeof(AbstractFile) == 8, "AbstractFile layout");
static_assert(offsetof(AbstractFile, m_priority) == 4, "AbstractFile::m_priority");

// StdioFile: vptr, m_priority, m_file, m_justWrote.
static_assert(sizeof(StdioFile) == 16, "StdioFile layout");
static_assert(offsetof(StdioFile, m_priority)   == 4,  "StdioFile::m_priority");
static_assert(offsetof(StdioFile, m_file)       == 8,  "StdioFile::m_file");
static_assert(offsetof(StdioFile, m_justWrote)  == 12, "StdioFile::m_justWrote");

// MemoryFile: vptr, m_priority, m_buffer, m_length, m_offset.
static_assert(offsetof(MemoryFile, m_priority) == 4,  "MemoryFile::m_priority");
static_assert(offsetof(MemoryFile, m_buffer)   == 8,  "MemoryFile::m_buffer");
static_assert(offsetof(MemoryFile, m_length)   == 12, "MemoryFile::m_length");
static_assert(offsetof(MemoryFile, m_offset)   == 16, "MemoryFile::m_offset");

// ZlibFile: vptr, m_priority, m_uncompressedLength, m_compressedBuffer,
//           m_compressedBufferLength, m_ownsCompressedBuffer,
//           m_decompressedMemoryFile.
static_assert(offsetof(ZlibFile, m_priority)             == 4,  "ZlibFile::m_priority");
static_assert(offsetof(ZlibFile, m_uncompressedLength)   == 8,  "ZlibFile::m_uncompressedLength");
static_assert(offsetof(ZlibFile, m_compressedBuffer)     == 12, "ZlibFile::m_compressedBuffer");
static_assert(offsetof(ZlibFile, m_compressedBufferLength) == 16, "ZlibFile::m_compressedBufferLength");
static_assert(offsetof(ZlibFile, m_ownsCompressedBuffer) == 20, "ZlibFile::m_ownsCompressedBuffer");
static_assert(offsetof(ZlibFile, m_decompressedMemoryFile) == 24, "ZlibFile::m_decompressedMemoryFile");

// FileStreamerFile: vptr, m_priority, m_file, m_owner, m_baseOffset,
//                   m_length, m_offset.
static_assert(offsetof(FileStreamerFile, m_priority)   == 4,  "FileStreamerFile::m_priority");
static_assert(offsetof(FileStreamerFile, m_file)       == 8,  "FileStreamerFile::m_file");
static_assert(offsetof(FileStreamerFile, m_owner)      == 12, "FileStreamerFile::m_owner");
static_assert(offsetof(FileStreamerFile, m_baseOffset) == 16, "FileStreamerFile::m_baseOffset");
static_assert(offsetof(FileStreamerFile, m_length)     == 20, "FileStreamerFile::m_length");
static_assert(offsetof(FileStreamerFile, m_offset)     == 24, "FileStreamerFile::m_offset");

// Compressor / ZlibCompressor: a single vptr (one virtual slot: the scalar
// deleting destructor for the virtual ~Compressor).
static_assert(sizeof(Compressor)     == 4, "Compressor layout");
static_assert(sizeof(ZlibCompressor) == 4, "ZlibCompressor layout");

#endif // RECOMP_VERIFY_FILE_STACK_LAYOUT_H
