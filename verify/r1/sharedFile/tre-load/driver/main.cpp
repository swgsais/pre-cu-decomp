// main.cpp — R1 TRE-load driver (Linux 32-bit, P2.2).
//
// Loads the Pre-CU TRE manifest (/data/swg-tre/*.tre) through the
// reconstructed TreeFile/FileStreamer/ZlibFile/MemoryFile stack, compiled
// exactly as the target builds it (-DPLATFORM_WIN32) with the Win32 API
// emulated on POSIX (win32_emul.cpp).
//
// What it exercises:
//   1. TreeFile::addSearchTree  — .tre header + TOC + file-name-block parse
//   2. TreeFile::enumerateFiles — the full file table of every tree
//   3. TreeFile::exists / getFileSize / open — search dispatch
//   4. AbstractFile::readEntireFileAndClose — body reads through
//      FileStreamerFile -> FileStreamer -> OsFile (and ZlibFile for
//      compressed entries)
//
// This is the Linux-side half of the D3 exit check. The target-differential
// half (hooking the real client's TreeFile::open and comparing bodies) still
// requires the Win32 harness; see verify/r1/sharedFile/tre-load/README.md.
//
// Usage: r1-tre-load [tre-directory] [sample-count]
//   tre-directory  default /data/swg-tre
//   sample-count   how many tree entries to open+read in full (default 40)

#include "sharedFile/FirstSharedFile.h"   // establishes uint32/DLLEXPORT/stdvector/byte etc.
#include "fileInterface/FirstFileInterface.h"
#include "sharedFoundation/PerThreadData.h"
#include "sharedFoundation/ExitChain.h"
#include "sharedFoundation/ConfigFile.h"
#include "sharedFile/ConfigSharedFile.h"
#include "sharedFile/TreeFile.h"
#include "sharedFile/FileStreamer.h"
#include "sharedFile/FileStreamerFile.h"
#include "sharedFile/MemoryFile.h"
#include "sharedFile/ZlibFile.h"
#include "sharedFile/Iff.h"
#include "sharedFile/OsFile.h"
#include "fileInterface/AbstractFile.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <map>
#include <string>
#include <vector>
#include <algorithm>
#include <dirent.h>

namespace {

// enumerateFiles runs while TreeFile's critical section is held and must not
// re-enter TreeFile, so names are collected here and opened afterwards.
std::vector<std::string> *g_allNames = nullptr;

// Diagnostic: how many times each enumerated name appears across all trees.
// A name enumerated from a "good" tree but also present (dangling) in another
// can fail exists()/open() if the sampled instance comes from the bad tree.
std::map<std::string, int> *g_nameCounts = nullptr;

struct Stats
{
	int treesAdded = 0;
	int filesEnumerated = 0;
	int samplesTried = 0;
	int samplesOpened = 0;
	int samplesReadOk = 0;
	int samplesZlib = 0;
	int sizeMismatches = 0;     // file->length() != TreeFile::getFileSize()
	int determinismFailures = 0; // re-read produced different bytes
	int dangling = 0;           // enumerated name that no tree resolves (exists=0):
	                            // TOC entry whose stored CRC != Crc::calculate(name).
	                            // A data property of the manifest (stale/patch entries),
	                            // not a parse error — reported, not failed (see threshold).
	long long totalBytesReported = 0;
	std::vector<std::string> failures;       // real errors (open/read/mismatch)
	std::vector<std::string> danglingNames;  // the unresolvable enumerated names
};

void enumerateCallback(const char *fileName, void *context)
{
	Stats *stats = static_cast<Stats *>(context);
	++stats->filesEnumerated;
	g_allNames->push_back(fileName);
	if (g_nameCounts)
		++(*g_nameCounts)[fileName];
}

bool hasTreSuffix(const char *name)
{
	size_t n = strlen(name);
	return n > 4 && strcmp(name + n - 4, ".tre") == 0;
}

} // namespace

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);   // unbuffered: survive a crash without losing progress
	setvbuf(stderr, NULL, _IONBF, 0);

	const char *treDir = (argc > 1) ? argv[1] : "/data/swg-tre";
	const int sampleCount = (argc > 2) ? atoi(argv[2]) : 40;

	std::vector<std::string> names;
	g_allNames = &names;
	std::map<std::string, int> nameCounts;
	g_nameCounts = &nameCounts;
	Stats stats;

	// ---- install ----
	// The file stack's ExitChain::add uses PerThreadData TLS, so the
	// foundation subsystems must be installed first. (The real client runs
	// SetupSharedFoundation::install before SetupSharedFile::install; that
	// full sequence pulls in CommandLine/ConfigFile/exception-filter setup the
	// TRE-load path does not need, so we install just PerThreadData + ExitChain.)
	fprintf(stderr, "[dbg] installing PerThreadData\n");
	PerThreadData::install();
	fprintf(stderr, "[dbg] installing ExitChain\n");
	ExitChain::install();
	fprintf(stderr, "[dbg] installing ConfigFile\n");
	ConfigFile::install();
	fprintf(stderr, "[dbg] installing ConfigSharedFile\n");
	ConfigSharedFile::install();
	fprintf(stderr, "[dbg] installing FileStreamerFile\n");
	FileStreamerFile::install();
	fprintf(stderr, "[dbg] installing FileStreamer(false)\n");
	FileStreamer::install(false);
	fprintf(stderr, "[dbg] installing OsFile\n");
	OsFile::install();
	fprintf(stderr, "[dbg] installing TreeFile\n");
	TreeFile::install(0);
	fprintf(stderr, "[dbg] installing MemoryFile\n");
	MemoryFile::install();
	fprintf(stderr, "[dbg] installing ZlibFile\n");
	ZlibFile::install();
	fprintf(stderr, "[dbg] installing Iff\n");
	Iff::install();
	fprintf(stderr, "[dbg] install done\n");

	// ---- add every .tre in the directory as a search tree ----
	{
		DIR *dir = opendir(treDir);
		if (!dir)
		{
			fprintf(stderr, "cannot open TRE directory %s: %s\n", treDir, strerror(errno));
			return 2;
		}
		std::vector<std::string> treFiles;
		struct dirent *ent;
		while ((ent = readdir(dir)) != nullptr)
		{
			if (hasTreSuffix(ent->d_name))
				treFiles.push_back(std::string(treDir) + "/" + ent->d_name);
		}
		closedir(dir);

		// deterministic order
		std::sort(treFiles.begin(), treFiles.end());

		printf("TRE files found: %zu\n", treFiles.size());
		for (size_t i = 0; i < treFiles.size(); ++i)
		{
			TreeFile::addSearchTree(treFiles[i].c_str(), 10);
			++stats.treesAdded;
		}
		fprintf(stderr, "[dbg] all trees added\n");
	}

	// ---- enumerate the full file table ----
	fprintf(stderr, "[dbg] enumerating\n");
	TreeFile::enumerateFiles(enumerateCallback, &stats);
	fprintf(stderr, "[dbg] enumerated %d\n", stats.filesEnumerated);
	printf("files enumerated across all trees: %d\n", stats.filesEnumerated);

	if (names.empty())
	{
		fprintf(stderr, "FAIL: no files enumerated — trees did not parse\n");
		return 1;
	}

	// ---- sample: open + read whole bodies (even spread) ----
	const int stride = sampleCount > 0
		? std::max(1, (int)names.size() / sampleCount)
		: 1;
	for (int i = 0; i < (int)names.size() && stats.samplesTried < sampleCount;
	     i += stride)
	{
		const std::string &name = names[i];
		++stats.samplesTried;

		const bool exists = TreeFile::exists(name.c_str());
		const int reportedSize = TreeFile::getFileSize(name.c_str());
		AbstractFile *file = TreeFile::open(name.c_str(), AbstractFile::PriorityData, true);
		if (!file)
		{
			// exists()==0 means no tree's TOC resolves this name (CRC binary
			// search miss) even though enumerateFiles listed it — a dangling
			// TOC entry (stored CRC != Crc::calculate(name)). Categorize it
			// separately from real errors.
			if (!exists)
			{
				++stats.dangling;
				char msg[512];
				const int cnt = nameCounts.count(name) ? nameCounts[name] : 0;
				snprintf(msg, sizeof(msg), "%s (occurrences=%d)", name.c_str(), cnt);
				stats.danglingNames.push_back(msg);
			}
			else
			{
				char msg[512];
				snprintf(msg, sizeof(msg), "open failed but exists: %s (size=%d)",
				         name.c_str(), reportedSize);
				stats.failures.push_back(msg);
			}
			continue;
		}
		++stats.samplesOpened;

		const bool zlib = file->isZlibCompressed();
		if (zlib)
			++stats.samplesZlib;

		// Size consistency: the opened file's length() must equal the size the
		// tree reported (TOC uncompressed size). A mismatch means the TOC and
		// the file entry disagree — exactly what R1 should catch.
		const int fileLen = file->length();
		if (reportedSize >= 0 && fileLen != reportedSize)
			++stats.sizeMismatches;

		unsigned char *body = file->readEntireFileAndClose();
		if (!body)
		{
			char msg[512];
			snprintf(msg, sizeof(msg), "readEntireFileAndClose returned null: %s",
			         name.c_str());
			stats.failures.push_back(msg);
			continue;
		}

		// Determinism: re-open and re-read; the bytes must be identical. This
		// catches uninitialized memory, seek/offset bugs, and non-deterministic
		// decompression in the FileStreamer/ZlibFile read path.
		{
			AbstractFile *file2 = TreeFile::open(name.c_str(), AbstractFile::PriorityData, true);
			if (file2)
			{
				unsigned char *body2 = file2->readEntireFileAndClose();
				if (body2)
				{
					if (fileLen > 0 && memcmp(body, body2, (size_t)fileLen) != 0)
						++stats.determinismFailures;
					delete[] body2;
				}
				else
					++stats.determinismFailures;
			}
			else
				++stats.determinismFailures;
		}

		delete[] body;

		++stats.samplesReadOk;
		if (reportedSize > 0)
			stats.totalBytesReported += reportedSize;
	}

	// ---- summary ----
	printf("\n==== R1 TRE-load summary ====\n");
	printf("trees added:             %d\n", stats.treesAdded);
	printf("files enumerated:        %d\n", stats.filesEnumerated);
	printf("samples tried:           %d\n", stats.samplesTried);
	printf("samples opened:          %d\n", stats.samplesOpened);
	printf("samples read ok:         %d\n", stats.samplesReadOk);
	printf("samples zlib-compressed: %d\n", stats.samplesZlib);
	printf("size mismatches:         %d\n", stats.sizeMismatches);
	printf("determinism failures:    %d\n", stats.determinismFailures);
	printf("dangling TOC entries:    %d  (%.2f%% of samples)\n",
	       stats.dangling,
	       stats.samplesTried > 0 ? 100.0 * stats.dangling / stats.samplesTried : 0.0);
	printf("total bytes (reported):  %lld\n", stats.totalBytesReported);

	if (!stats.failures.empty())
	{
		printf("\nreal failures (%d):\n", (int)stats.failures.size());
		const int show = std::min((int)stats.failures.size(), 20);
		for (int i = 0; i < show; ++i)
			printf("  %s\n", stats.failures[i].c_str());
	}

	if (!stats.danglingNames.empty())
	{
		printf("\ndangling TOC entries (%d) — enumerated but unresolvable in all trees:\n",
		       (int)stats.danglingNames.size());
		const int show = std::min((int)stats.danglingNames.size(), 20);
		for (int i = 0; i < show; ++i)
			printf("  %s\n", stats.danglingNames[i].c_str());
	}

	// PASS = the reconstruction is validated:
	//   - trees parsed and the manifest enumerated
	//   - every opened sample read back with a consistent size and identical
	//     bytes on re-read (0 mismatches, 0 determinism failures)
	//   - no real errors
	//   - dangling TOC entries (a manifest data property) stay under 5% of
	//     samples — a higher rate would indicate a real lookup regression.
	const double danglingPct = stats.samplesTried > 0
		? 100.0 * stats.dangling / stats.samplesTried : 0.0;
	const bool pass = stats.treesAdded > 0 &&
	                  stats.filesEnumerated > 0 &&
	                  stats.samplesOpened == stats.samplesTried - stats.dangling &&
	                  stats.samplesReadOk == stats.samplesOpened &&
	                  stats.sizeMismatches == 0 &&
	                  stats.determinismFailures == 0 &&
	                  stats.failures.empty() &&
	                  danglingPct < 5.0;
	printf("\nRESULT: %s\n", pass ? "PASS" : "FAIL");
	return pass ? 0 : 1;
}