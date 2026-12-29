// Hash lookup on the home page. A port of loaderlens_core/hashes.py: same six
// algorithms, same seed list (loaderlens_core/winapi.py), names indexed as
// written and lowercased. Nothing leaves the page.

const EXPORTS = {
  "kernel32.dll": `
    CloseHandle CreateEventA CreateEventW CreateFileA CreateFileW CreateFileMappingA
    CreateFileMappingW CreateMutexA CreateMutexW CreatePipe CreateProcessA CreateProcessW
    CreateRemoteThread CreateThread CreateToolhelp32Snapshot DebugBreak DuplicateHandle
    ExitProcess ExpandEnvironmentStringsA FindResourceA FindResourceW FlushInstructionCache
    GetComputerNameA GetComputerNameW GetCurrentProcess GetCurrentProcessId
    GetCurrentThreadId GetEnvironmentVariableA GetEnvironmentVariableW GetFileSize
    GetLastError GetModuleFileNameA GetModuleFileNameW GetModuleHandleA GetModuleHandleW
    GetProcAddress GetProcessHeap GetStartupInfoA GetStartupInfoW GetSystemDirectoryA
    GetSystemDirectoryW GetSystemInfo GetTempPathA GetTempPathW GetThreadContext
    GetTickCount GetTickCount64 GetUserNameA GetUserNameW GetVersionExA GetVersionExW
    GetWindowsDirectoryA GetWindowsDirectoryW GlobalAlloc GlobalFree HeapAlloc HeapFree
    IsDebuggerPresent CheckRemoteDebuggerPresent LoadLibraryA LoadLibraryW LoadResource
    LocalAlloc LocalFree LockResource MapViewOfFile Module32First Module32Next OpenMutexA
    OpenMutexW OpenProcess OutputDebugStringA OutputDebugStringW PeekNamedPipe
    Process32First Process32FirstW Process32Next Process32NextW QueryPerformanceCounter
    ReadFile ReadProcessMemory ReleaseMutex ResetEvent ResumeThread SetEvent SetFilePointer
    SetThreadContext SizeofResource Sleep SuspendThread TerminateProcess UnmapViewOfFile
    VirtualAlloc VirtualAllocEx VirtualFree VirtualProtect VirtualProtectEx
    WaitForMultipleObjects WaitForSingleObject WinExec WriteFile WriteProcessMemory`,
  "ntdll.dll": `
    LdrGetProcedureAddress LdrLoadDll NtAllocateVirtualMemory NtClose NtContinue
    NtCreateSection NtCreateThreadEx NtDelayExecution NtFlushInstructionCache
    NtGetContextThread NtMapViewOfSection NtOpenProcess NtProtectVirtualMemory
    NtQueryInformationProcess NtQuerySystemInformation NtQueryVirtualMemory
    NtReadVirtualMemory NtSetContextThread NtSetInformationThread NtTerminateProcess
    NtUnmapViewOfSection NtWriteVirtualMemory RtlAddVectoredExceptionHandler RtlAllocateHeap
    RtlFreeHeap RtlInitUnicodeString RtlMoveMemory RtlZeroMemory`,
  "advapi32.dll": `
    AdjustTokenPrivileges ControlService CreateServiceA CreateServiceW CryptAcquireContextA
    CryptAcquireContextW CryptCreateHash CryptGenRandom CryptGetHashParam CryptHashData
    CryptReleaseContext DeleteService GetTokenInformation LookupPrivilegeValueA
    LookupPrivilegeValueW OpenProcessToken OpenSCManagerA OpenSCManagerW OpenServiceA
    OpenServiceW RegCloseKey RegCreateKeyExA RegCreateKeyExW RegOpenKeyExA RegOpenKeyExW
    RegQueryValueExA RegQueryValueExW RegSetValueExA RegSetValueExW StartServiceA
    StartServiceW`,
  "user32.dll": `
    CallNextHookEx EnumWindows FindWindowA FindWindowW GetAsyncKeyState GetClipboardData
    GetDesktopWindow GetForegroundWindow GetKeyState GetWindowTextA GetWindowTextW
    MessageBoxA MessageBoxW OpenClipboard SetWindowsHookExA SetWindowsHookExW
    UnhookWindowsHookEx`,
  "ws2_32.dll": `
    WSACleanup WSAStartup accept bind closesocket connect getaddrinfo gethostbyname htons
    inet_addr listen recv recvfrom select send sendto socket`,
  "wininet.dll": `
    HttpOpenRequestA HttpOpenRequestW HttpSendRequestA HttpSendRequestW InternetCloseHandle
    InternetConnectA InternetConnectW InternetCrackUrlA InternetCrackUrlW InternetOpenA
    InternetOpenUrlA InternetOpenUrlW InternetOpenW InternetReadFile InternetSetOptionA
    InternetSetOptionW InternetWriteFile`,
  "winhttp.dll": `
    WinHttpCloseHandle WinHttpConnect WinHttpOpen WinHttpOpenRequest WinHttpReadData
    WinHttpReceiveResponse WinHttpSendRequest WinHttpSetOption`,
  "shell32.dll": `
    CommandLineToArgvW SHFileOperationA SHFileOperationW SHGetFolderPathA SHGetFolderPathW
    ShellExecuteA ShellExecuteExA ShellExecuteExW ShellExecuteW`,
  "crypt32.dll": `
    CertCloseStore CertOpenStore CryptProtectData CryptUnprotectData`,
  "ole32.dll": `
    CoCreateInstance CoInitialize CoInitializeEx CoUninitialize OleInitialize`,
  "psapi.dll": `
    EnumProcessModules EnumProcesses GetModuleBaseNameA GetModuleBaseNameW
    GetModuleInformation`,
  "iphlpapi.dll": `
    GetAdaptersInfo GetExtendedTcpTable GetExtendedUdpTable`,
  "dbghelp.dll": `
    MiniDumpWriteDump SymFromAddr SymInitialize`,
};

const bytes = (name) => Array.from(name, (c) => c.charCodeAt(0));
const hex = (value, bits) => "0x" + value.toString(16).padStart(bits / 4, "0");

function ror13(name) {
  let h = 0;
  for (const b of bytes(name)) h = (((h >>> 13) | (h << 19)) + b) >>> 0;
  return h;
}

function fnv32(name) {
  let h = 0x811c9dc5;
  for (const b of bytes(name)) h = Math.imul(h ^ b, 0x01000193) >>> 0;
  return h;
}

function fnv64(name) {
  let h = 0xcbf29ce484222325n;
  for (const b of bytes(name)) h = BigInt.asUintN(64, (h ^ BigInt(b)) * 0x100000001b3n);
  return h;
}

function crc32(name) {
  let h = 0xffffffff;
  for (const b of bytes(name)) {
    h ^= b;
    for (let i = 0; i < 8; i++) h = (h >>> 1) ^ (h & 1 ? 0xedb88320 : 0);
  }
  return ~h >>> 0;
}

function djb2(name) {
  let h = 5381;
  for (const b of bytes(name)) h = (Math.imul(h, 33) + b) >>> 0;
  return h;
}

function djb2xor(name) {
  let h = 5381;
  for (const b of bytes(name)) h = (Math.imul(h, 33) ^ b) >>> 0;
  return h;
}

const ALGORITHMS = [
  ["ror13_add", 32, ror13],
  ["fnv1a32", 32, fnv32],
  ["fnv1a64", 64, fnv64],
  ["crc32", 32, crc32],
  ["djb2", 32, djb2],
  ["djb2_xor", 32, djb2xor],
];

const NAMES = Object.entries(EXPORTS).flatMap(([dll, names]) =>
  names.trim().split(/\s+/).map((name) => ({ dll, name })),
);
const byLowerName = new Map(NAMES.map((entry) => [entry.name.toLowerCase(), entry]));

// Reverse table, built the first time someone pastes a constant.
let reverse;
function reverseTable() {
  if (reverse) return reverse;
  reverse = new Map();
  for (const { dll, name } of NAMES) {
    for (const column of name === name.toLowerCase() ? [0] : [0, 1]) {
      const text = column ? name.toLowerCase() : name;
      for (const [algo, bits, fn] of ALGORITHMS) {
        const key = hex(fn(text), bits);
        if (!reverse.has(key)) reverse.set(key, []);
        reverse.get(key).push({ dll, name, algo, column });
      }
    }
  }
  return reverse;
}

// 0x91afca54, 91AFCA54h and bare 8 or 16 digit constants. Returns bigint or null.
function parseConstant(text) {
  const match =
    /^0x([0-9a-f]{1,16})$/i.exec(text) ||
    /^([0-9][0-9a-f]{0,16})h$/i.exec(text) ||
    /^((?=.*\d)(?:[0-9a-f]{8}|[0-9a-f]{16}))$/i.exec(text);
  return match ? BigInt.asUintN(64, BigInt("0x" + match[1])) : null;
}

function findConstant(value) {
  const table = reverseTable();
  const low = BigInt.asUintN(32, value);
  const found = [...(table.get(hex(value, 64)) || [])];
  // A 32-bit immediate, zero- or sign-extended into a 64-bit register.
  if (low === value || value >> 32n === 0xffffffffn) found.push(...(table.get(hex(low, 32)) || []));
  return found;
}

const form = document.querySelector(".lookup");
const input = form.querySelector("input");
const output = form.querySelector("output");
const cells = Array.from(form.querySelectorAll("tbody tr"), (tr) => [...tr.querySelectorAll("td span")]);

function say(title, detail) {
  const b = document.createElement("b");
  const span = document.createElement("span");
  b.textContent = title;
  span.textContent = detail;
  output.replaceChildren(...(title ? [b, span] : [span]));
}

function fill(name, hits = []) {
  ALGORITHMS.forEach(([algo, bits, fn], row) => {
    [name, name.toLowerCase()].forEach((text, column) => {
      const cell = cells[row][column];
      cell.textContent = name ? hex(fn(text), bits) : "-";
      cell.className = hits.some((h) => h.algo === algo && h.column === column) ? "hit" : "";
    });
  });
}

function update() {
  const text = input.value.trim();

  if (!text) {
    fill("");
    return say("", "Type an export name, or paste a 32 or 64-bit constant.");
  }

  const value = parseConstant(text);
  if (value !== null) {
    const found = findConstant(value);
    if (!found.length) {
      fill("");
      return say("", `No match in the ${NAMES.length} built-in names. loaderlens takes your own wordlist.`);
    }
    const { dll, name } = found[0];
    const hits = found.filter((h) => h.name === name);
    const others = [...new Set(found.map((h) => h.name))].filter((n) => n !== name);
    const how = hits.map((h) => `${h.algo} of the ${h.column ? "lowercased name" : "name as written"}`);
    fill(name, hits);
    return say(`${dll}!${name}`, how.join(", ") + (others.length ? `. Collides with ${others.join(", ")}` : ""));
  }

  const odd = Array.from(text).find((c) => c.charCodeAt(0) < 0x21 || c.charCodeAt(0) > 0x7e);
  if (odd) {
    fill("");
    return say("", odd.trim() ? `Export names are ASCII, "${odd}" is not.` : "One export name at a time, no spaces.");
  }

  const known = byLowerName.get(text.toLowerCase());
  fill(text);
  if (known) return say(`${known.dll}!${known.name}`, "Known export, hashed as typed.");
  say(text, "Not in the built-in list, hashed as typed.");
}

input.addEventListener("input", update);
form.addEventListener("submit", (event) => event.preventDefault());
form.addEventListener("click", (event) => {
  const button = event.target.closest("button");
  if (!button) return;
  input.value = button.textContent;
  update();
});

// The browser may restore an earlier value on back navigation.
if (input.value !== input.defaultValue) update();
