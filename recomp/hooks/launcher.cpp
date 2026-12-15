// pre-cu-decomp
// unit:    recomp/hooks/launcher.cpp (hybrid client launcher)
// target:  SwgClient_r 0.0.119.798 (58012E57...)
// origin:  written in this repository
//
// usage: swgrecomp_launcher <path-to-SwgClient_r.exe> [client args...]
// Starts the original client suspended, injects swgrecomp.dll (next to this
// launcher), then resumes. The exe is never modified on disk.
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string>

static bool sha256(const char *path, char out[65])
{
	HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
	if (f == INVALID_HANDLE_VALUE) return false;
	HCRYPTPROV p; HCRYPTHASH h;
	CryptAcquireContext(&p, 0, 0, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
	CryptCreateHash(p, CALG_SHA_256, 0, 0, &h);
	BYTE buf[65536]; DWORD n;
	while (ReadFile(f, buf, sizeof buf, &n, 0) && n) CryptHashData(h, buf, n, 0);
	BYTE d[32]; DWORD dl = 32;
	CryptGetHashParam(h, HP_HASHVAL, d, &dl, 0);
	for (int i = 0; i < 32; ++i) sprintf(out + i * 2, "%02X", d[i]);
	CryptDestroyHash(h); CryptReleaseContext(p, 0); CloseHandle(f);
	return true;
}

int main(int argc, char **argv)
{
	static const char kHash[] = "58012E57CEBC499454812BA7ED96B1289DB01E520963B4FC364EDB41C322B2A8";
	if (argc < 2) { puts("usage: swgrecomp_launcher <SwgClient_r.exe> [args]"); return 2; }
	char h[65];
	if (!sha256(argv[1], h) || _stricmp(h, kHash)) { printf("target hash mismatch: %s\n", h); return 3; }

	char self[MAX_PATH]; GetModuleFileNameA(NULL, self, MAX_PATH);
	std::string dll(self); dll.resize(dll.rfind('\\') + 1); dll += "swgrecomp.dll";
	if (GetFileAttributesA(dll.c_str()) == INVALID_FILE_ATTRIBUTES) { printf("missing %s\n", dll.c_str()); return 4; }

	if (getenv("SWGRECOMP_TESTLOAD"))
	{
		HMODULE m = LoadLibraryA(dll.c_str());
		printf("test load: %p err=%lu\n", (void *)m, GetLastError());
		return m ? 0 : 7;
	}

	std::string cmd = std::string("\"") + argv[1] + "\"";
	for (int i = 2; i < argc; ++i) cmd += std::string(" ") + argv[i];
	std::string dir(argv[1]); dir.resize(dir.find_last_of("\\/") == std::string::npos ? 0 : dir.find_last_of("\\/"));

	STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
	if (!CreateProcessA(argv[1], &cmd[0], 0, 0, FALSE, CREATE_SUSPENDED, 0, getenv("SWGRECOMP_CWD") ? getenv("SWGRECOMP_CWD") : (dir.empty() ? 0 : dir.c_str()), &si, &pi))
	{ printf("CreateProcess failed %lu\n", GetLastError()); return 5; }

	void *mem = VirtualAllocEx(pi.hProcess, 0, dll.size() + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	WriteProcessMemory(pi.hProcess, mem, dll.c_str(), dll.size() + 1, 0);
	HANDLE t = CreateRemoteThread(pi.hProcess, 0, 0,
		(LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleA("kernel32"), "LoadLibraryA"), mem, 0, 0);
	if (!t) { printf("inject failed %lu\n", GetLastError()); TerminateProcess(pi.hProcess, 1); return 6; }
	WaitForSingleObject(t, 15000);
	DWORD ok = 0; GetExitCodeThread(t, &ok);
	printf("dll load: %s\n", ok ? "ok" : "FAILED");
	ResumeThread(pi.hThread);
	WaitForSingleObject(pi.hProcess, INFINITE);
	DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
	return (int)code;
}
