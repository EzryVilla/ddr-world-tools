#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <psapi.h>

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

namespace {

constexpr unsigned char FRAME_HELLO        = 0x01;
constexpr unsigned char FRAME_HELLO_ACK    = 0x02;
constexpr unsigned char FRAME_UDP_BCAST    = 0x03;
constexpr unsigned char FRAME_TCP_OPEN     = 0x04;
constexpr unsigned char FRAME_TCP_OPEN_ACK = 0x05;
constexpr unsigned char FRAME_TCP_DATA     = 0x06;
constexpr unsigned char FRAME_TCP_CLOSE    = 0x07;
constexpr unsigned char FRAME_PING         = 0x08;
constexpr unsigned char FRAME_PONG         = 0x09;

constexpr size_t FRAME_MAX = 64 * 1024;
constexpr unsigned short AVS_UDP_PORT_1   = 5854;
constexpr unsigned short AVS_UDP_PORT_2   = 5924;
constexpr unsigned short LIBCOMM_UDP_PORT = 6198;
constexpr unsigned short LIBCOMM_TCP_PORT = 5700;
constexpr unsigned short UDP_TAG_MAGIC    = 0xB910;
constexpr DWORD PING_INTERVAL_MS = 5000;
constexpr DWORD IDLE_TIMEOUT_MS  = 20000;

struct Config {
  bool enabled = false;
  bool allowLan = true;
  bool log = true;
  bool autoRoom = true;
  bool autoSide = true;
  std::string host = "127.0.0.1";
  unsigned short port = 5700;
  std::string room = "default";
  std::string pcbid;
  std::string name;
  int side = 1;
};

using GetTestModeS32Fn = int (*)(const char*, int*);
using AvsCrc16Fn       = unsigned short (*)(unsigned short, const void*, unsigned int);
GetTestModeS32Fn g_getTestModeS32 = nullptr;
AvsCrc16Fn       g_avsCrc16       = nullptr;

using BindFn        = int (WSAAPI*)(SOCKET, const sockaddr*, int);
using SendToFn      = int (WSAAPI*)(SOCKET, const char*, int, int, const sockaddr*, int);
using WsaSendToFn   = int (WSAAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const sockaddr*, int, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
using ConnectFn     = int (WSAAPI*)(SOCKET, const sockaddr*, int);
using WsaConnectFn  = int (WSAAPI*)(SOCKET, const sockaddr*, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
using SendFn        = int (WSAAPI*)(SOCKET, const char*, int, int);
using RecvFn        = int (WSAAPI*)(SOCKET, char*, int, int);
using CloseSocketFn = int (WSAAPI*)(SOCKET);

HMODULE g_selfModule = nullptr;
HMODULE g_ws2Module  = nullptr;
Config g_config;
std::string g_baseDir;

std::mutex g_logMutex;
FILE* g_logFile = nullptr;

std::atomic<bool> g_running{ true };
std::atomic<bool> g_authenticated{ false };
std::atomic<unsigned char> g_myPeerId{ 0 };
std::atomic<unsigned char> g_lastSeenUdpPeerId{ 2 };
std::atomic<unsigned int> g_nextStreamId{ 1 };
std::atomic<unsigned long> g_udpBindIp5854{ 0 };
std::atomic<unsigned long> g_udpBindIp5924{ 0 };
std::atomic<unsigned long> g_udpBindIp6198{ 0 };
std::atomic<unsigned long> g_udpBindIp5700{ 0 };
std::atomic<unsigned long> g_libcommTcpBindIp{ 0 };
std::atomic<unsigned long> g_relayServerIp{ 0 };
std::atomic<unsigned long> g_localLanIp{ 0 };
std::atomic<unsigned int> g_udpTxLogCount{ 0 };
std::atomic<unsigned int> g_udpRxLogCount{ 0 };
std::atomic<unsigned int> g_udp6198TxLogCount{ 0 };
std::atomic<unsigned int> g_udp6198RxLogCount{ 0 };
std::atomic<unsigned int> g_udp5700TxLogCount{ 0 };
std::atomic<unsigned int> g_udp5700RxLogCount{ 0 };

std::mutex g_relaySendMutex;
SOCKET g_relaySocket = INVALID_SOCKET;

SOCKET g_proxyListen = INVALID_SOCKET;
unsigned short g_proxyPort = 0;

std::mutex g_pendingMutex;
std::deque<unsigned char> g_pendingTargets;

std::mutex g_streamMutex;
std::unordered_map<unsigned int, SOCKET> g_streams;

std::mutex g_injectSockMutex;
std::unordered_map<unsigned int, SOCKET> g_injectSockets;

std::mutex g_beaconMutex;
std::vector<unsigned char> g_lastBeacon5854;
std::vector<unsigned char> g_lastBeacon5924;
std::unordered_set<unsigned char> g_seenPeers;

BindFn        g_realBind        = nullptr;
SendToFn      g_realSendTo      = nullptr;
WsaSendToFn   g_realWsaSendTo   = nullptr;
ConnectFn     g_realConnect     = nullptr;
WsaConnectFn  g_realWsaConnect  = nullptr;
SendFn        g_realSend        = nullptr;
RecvFn        g_realRecv        = nullptr;
CloseSocketFn g_realCloseSocket = nullptr;

std::string GetModuleDir(HMODULE mod) {
  char path[MAX_PATH] = {};
  GetModuleFileNameA(mod, path, MAX_PATH);
  std::string s(path);
  size_t slash = s.find_last_of("\\/");
  return (slash == std::string::npos) ? "" : s.substr(0, slash + 1);
}

void Log(const char* format, ...) {
  if (!g_config.log) return;
  char message[1024];
  va_list args;
  va_start(args, format);
  vsnprintf(message, sizeof(message), format, args);
  va_end(args);

  SYSTEMTIME st;
  GetLocalTime(&st);
  char line[1152];
  snprintf(line, sizeof(line), "%02u:%02u:%02u.%03u [bpl_relay] %s\n",
           st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, message);

  std::lock_guard<std::mutex> lock(g_logMutex);
  OutputDebugStringA(line);
  if (!g_logFile && !g_baseDir.empty()) {
    std::string logPath = g_baseDir + "bpl_relay.log";
    g_logFile = fopen(logPath.c_str(), "a");
  }
  if (g_logFile) {
    fputs(line, g_logFile);
    fflush(g_logFile);
  }
}

std::string Trim(std::string value) {
  const char* ws = " \t\r\n";
  size_t first = value.find_first_not_of(ws);
  if (first == std::string::npos) return "";
  size_t last = value.find_last_not_of(ws);
  return value.substr(first, last - first + 1);
}

std::string ReadIni(const char* key, const char* fallback) {
  std::string iniPath = g_baseDir + "bpl_relay.ini";
  char value[512] = {};
  GetPrivateProfileStringA("bpl_relay", key, fallback, value, sizeof(value), iniPath.c_str());
  return std::string(value);
}

std::string JsonEscape(const std::string& value) {
  std::string out;
  out.reserve(value.size());
  for (unsigned char c : value) {
    if (c == '"' || c == '\\') out.push_back('\\');
    if (c >= 32) out.push_back(static_cast<char>(c));
  }
  return out;
}

std::string ExtractXmlTag(const std::string& text, const std::string& tag) {
  std::string open = "<" + tag + ">";
  size_t start = text.find(open);
  if (start == std::string::npos) {
    open = "<" + tag + " ";
    start = text.find(open);
    if (start == std::string::npos) return "";
    start = text.find('>', start);
    if (start == std::string::npos) return "";
    ++start;
  } else {
    start += open.size();
  }
  size_t end = text.find("</" + tag + ">", start);
  if (end == std::string::npos) return "";
  return Trim(text.substr(start, end - start));
}

std::string ParsePcbid() {
  std::string fromIni = Trim(ReadIni("pcbid", ""));
  if (!fromIni.empty()) return fromIni;

  std::string cmd(GetCommandLineA());
  const char* keys[] = { "-p", "--pcbid" };
  for (const char* key : keys) {
    size_t pos = 0;
    while ((pos = cmd.find(key, pos)) != std::string::npos) {
      bool boundaryBefore = (pos == 0) || isspace(static_cast<unsigned char>(cmd[pos - 1]));
      size_t after = pos + strlen(key);
      bool boundaryAfter = (after < cmd.size()) && isspace(static_cast<unsigned char>(cmd[after]));
      if (boundaryBefore && boundaryAfter) {
        size_t p = after;
        while (p < cmd.size() && isspace(static_cast<unsigned char>(cmd[p]))) ++p;
        size_t end = p;
        while (end < cmd.size() && !isspace(static_cast<unsigned char>(cmd[end]))) ++end;
        if (end > p) return Trim(cmd.substr(p, end - p));
      }
      pos = after;
    }
  }

  std::string exeDir = GetModuleDir(nullptr);
  const std::string candidates[] = {
    exeDir + "conf\\nvram\\0\\ea3-config.xml",
    exeDir + "prop\\ea3-config.xml",
    g_baseDir + "prop\\ea3-config.xml",
  };
  for (const std::string& xmlPath : candidates) {
    HANDLE file = CreateFileA(xmlPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) continue;
    DWORD size = GetFileSize(file, nullptr);
    if (size == INVALID_FILE_SIZE || size > 1024 * 1024) {
      CloseHandle(file);
      continue;
    }
    std::string text(size, '\0');
    DWORD read = 0;
    ReadFile(file, text.data(), size, &read, nullptr);
    CloseHandle(file);
    text.resize(read);
    std::string pcbid = ExtractXmlTag(text, "pcbid");
    if (pcbid.empty()) pcbid = ExtractXmlTag(text, "pcb_id");
    if (!pcbid.empty()) return pcbid;
  }
  return "";
}

void LoadConfig() {
  g_baseDir = GetModuleDir(g_selfModule ? g_selfModule : nullptr);
  g_config.enabled  = ReadIni("enabled", "0") == "1";
  g_config.allowLan = ReadIni("allow_lan", "1") != "0";
  g_config.log      = ReadIni("log", "1") != "0";
  g_config.host     = Trim(ReadIni("host", "127.0.0.1"));
  g_config.port     = static_cast<unsigned short>(atoi(ReadIni("port", "5700").c_str()));

  std::string roomVal = Trim(ReadIni("room", "auto"));
  if (roomVal.empty() || _stricmp(roomVal.c_str(), "auto") == 0) {
    g_config.autoRoom = true;
    g_config.room = "";
  } else {
    g_config.autoRoom = false;
    g_config.room = roomVal;
  }

  std::string sideVal = Trim(ReadIni("side", "auto"));
  if (sideVal.empty() || _stricmp(sideVal.c_str(), "auto") == 0) {
    g_config.autoSide = true;
    g_config.side = 1;
  } else {
    g_config.autoSide = false;
    g_config.side = atoi(sideVal.c_str()) == 2 ? 2 : 1;
  }

  g_config.pcbid = ParsePcbid();
  g_config.name  = Trim(ReadIni("name", ""));
  if (g_config.name.empty()) g_config.name = g_config.pcbid;
}

GetTestModeS32Fn ResolveTestModeGetter() {
  if (g_getTestModeS32) return g_getTestModeS32;
  const char* mods[] = { "arkmdxp4.dll", "arkmdxbio2.dll", "arkmdxp3.dll" };
  for (const char* name : mods) {
    HMODULE h = GetModuleHandleA(name);
    if (!h) continue;
    auto fn = reinterpret_cast<GetTestModeS32Fn>(GetProcAddress(h, "arkGetTestModeSettingsS32"));
    if (fn) {
      g_getTestModeS32 = fn;
      Log("Resolved arkGetTestModeSettingsS32 from %s", name);
      return fn;
    }
  }
  return nullptr;
}

AvsCrc16Fn ResolveAvsCrc16() {
  if (g_avsCrc16) return g_avsCrc16;
  HMODULE h = GetModuleHandleA("libavs-win64.dll");
  if (!h) return nullptr;
  auto fn = reinterpret_cast<AvsCrc16Fn>(GetProcAddress(h, MAKEINTRESOURCEA(271)));
  if (fn) {
    g_avsCrc16 = fn;
    Log("Resolved libavs-win64.dll#271 (CRC16)");
  }
  return fn;
}

bool ReadActiveRoomAndSide(std::string* outRoom, int* outSide) {
  GetTestModeS32Fn getter = (g_config.autoRoom || g_config.autoSide) ? ResolveTestModeGetter() : nullptr;

  if (g_config.autoRoom) {
    if (!getter) return false;
    int grp = 0;
    if (getter("networkOptions/matching_group/current", &grp) != 0) return false;
    if (grp <= 0) return false; // PAIRING GROUP = OFF
    if (grp >= 1 && grp <= 26) {
      char ch = static_cast<char>('a' + (grp - 1));
      *outRoom = std::string(1, ch);
    } else {
      *outRoom = "group-" + std::to_string(grp);
    }
  } else {
    *outRoom = g_config.room;
  }

  if (g_config.autoSide) {
    if (!getter) {
      *outSide = 1;
    } else {
      // matching_side: 0 = LEFT (Host, side 1), 1 = RIGHT (Guest, side 2)
      int rawSide = 0;
      if (getter("networkOptions/matching_side/current", &rawSide) == 0) {
        *outSide = (rawSide == 1) ? 2 : 1;
      } else {
        *outSide = 1;
      }
    }
  } else {
    *outSide = g_config.side;
  }
  return true;
}

bool SendAllRaw(SOCKET sock, const unsigned char* data, size_t len) {
  size_t sent = 0;
  while (sent < len) {
    int n = g_realSend(sock, reinterpret_cast<const char*>(data + sent),
                       static_cast<int>(len - sent), 0);
    if (n > 0) {
      sent += static_cast<size_t>(n);
      continue;
    }
    if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
      fd_set wfds;
      FD_ZERO(&wfds);
      FD_SET(sock, &wfds);
      timeval tv{ 1, 0 };
      if (select(0, nullptr, &wfds, nullptr, &tv) <= 0) return false;
      continue;
    }
    return false;
  }
  return true;
}

bool SendRelayFrame(unsigned char type, const unsigned char* payloadData, size_t payloadSize) {
  if (payloadSize > FRAME_MAX) return false;
  std::vector<unsigned char> frame(5 + payloadSize);
  frame[0] = type;
  unsigned int length = static_cast<unsigned int>(payloadSize);
  frame[1] = static_cast<unsigned char>((length >> 24) & 0xff);
  frame[2] = static_cast<unsigned char>((length >> 16) & 0xff);
  frame[3] = static_cast<unsigned char>((length >> 8) & 0xff);
  frame[4] = static_cast<unsigned char>(length & 0xff);
  if (payloadSize > 0 && payloadData) {
    memcpy(frame.data() + 5, payloadData, payloadSize);
  }

  std::lock_guard<std::mutex> lock(g_relaySendMutex);
  if (g_relaySocket == INVALID_SOCKET) return false;
  return SendAllRaw(g_relaySocket, frame.data(), frame.size());
}

void SendTcpClose(unsigned int streamId) {
  unsigned char payload[4] = {
    static_cast<unsigned char>((streamId >> 24) & 0xff),
    static_cast<unsigned char>((streamId >> 16) & 0xff),
    static_cast<unsigned char>((streamId >> 8) & 0xff),
    static_cast<unsigned char>(streamId & 0xff),
  };
  SendRelayFrame(FRAME_TCP_CLOSE, payload, 4);
}

void CloseAllStreams() {
  std::vector<SOCKET> toClose;
  {
    std::lock_guard<std::mutex> lock(g_streamMutex);
    for (auto& kv : g_streams) toClose.push_back(kv.second);
    g_streams.clear();
  }
  for (SOCKET s : toClose) {
    shutdown(s, SD_BOTH);
    g_realCloseSocket(s);
  }
}

struct StreamPumpArgs {
  unsigned int streamId;
  SOCKET sock;
};

DWORD WINAPI StreamPumpThread(LPVOID param) {
  auto* args = reinterpret_cast<StreamPumpArgs*>(param);
  unsigned int streamId = args->streamId;
  SOCKET sock = args->sock;
  delete args;

  char buffer[8192];
  while (g_running.load()) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(sock, &rfds);
    timeval tv{ 0, 50000 };
    int ready = select(0, &rfds, nullptr, nullptr, &tv);
    if (ready < 0) break;
    if (ready == 0) continue;

    int received = g_realRecv(sock, buffer, sizeof(buffer), 0);
    if (received <= 0) {
      if (received == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) continue;
      break;
    }

    std::vector<unsigned char> payload(4 + static_cast<size_t>(received));
    payload[0] = static_cast<unsigned char>((streamId >> 24) & 0xff);
    payload[1] = static_cast<unsigned char>((streamId >> 16) & 0xff);
    payload[2] = static_cast<unsigned char>((streamId >> 8) & 0xff);
    payload[3] = static_cast<unsigned char>(streamId & 0xff);
    memcpy(payload.data() + 4, buffer, static_cast<size_t>(received));
    if (!SendRelayFrame(FRAME_TCP_DATA, payload.data(), payload.size())) break;
  }

  bool removed = false;
  {
    std::lock_guard<std::mutex> lock(g_streamMutex);
    auto it = g_streams.find(streamId);
    if (it != g_streams.end() && it->second == sock) {
      g_streams.erase(it);
      removed = true;
    }
  }
  shutdown(sock, SD_BOTH);
  g_realCloseSocket(sock);
  if (removed) SendTcpClose(streamId);
  return 0;
}

DWORD WINAPI ProxyAcceptThread(LPVOID) {
  while (g_running.load()) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(g_proxyListen, &rfds);
    timeval tv{ 0, 100000 };
    if (select(0, &rfds, nullptr, nullptr, &tv) <= 0) continue;

    SOCKET accepted = accept(g_proxyListen, nullptr, nullptr);
    if (accepted == INVALID_SOCKET) continue;

    if (!g_authenticated.load()) {
      g_realCloseSocket(accepted);
      continue;
    }

    unsigned char targetPeerId = g_lastSeenUdpPeerId.load();
    {
      std::lock_guard<std::mutex> lock(g_pendingMutex);
      if (!g_pendingTargets.empty()) {
        targetPeerId = g_pendingTargets.front();
        g_pendingTargets.pop_front();
      }
    }

    BOOL nodelay = TRUE;
    setsockopt(accepted, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

    unsigned int streamId = g_nextStreamId.fetch_add(1);
    {
      std::lock_guard<std::mutex> lock(g_streamMutex);
      g_streams[streamId] = accepted;
    }

    unsigned char openPayload[5] = {
      static_cast<unsigned char>((streamId >> 24) & 0xff),
      static_cast<unsigned char>((streamId >> 16) & 0xff),
      static_cast<unsigned char>((streamId >> 8) & 0xff),
      static_cast<unsigned char>(streamId & 0xff),
      targetPeerId,
    };
    if (!SendRelayFrame(FRAME_TCP_OPEN, openPayload, 5)) {
      std::lock_guard<std::mutex> lock(g_streamMutex);
      g_streams.erase(streamId);
      g_realCloseSocket(accepted);
      continue;
    }

    Log("Guest TCP proxy accepted -> TCP_OPEN stream=%u targetPeer=%u", streamId, targetPeerId);
    auto* args = new StreamPumpArgs{ streamId, accepted };
    HANDLE t = CreateThread(nullptr, 0, StreamPumpThread, args, 0, nullptr);
    if (t) CloseHandle(t);
    else {
      delete args;
      std::lock_guard<std::mutex> lock(g_streamMutex);
      g_streams.erase(streamId);
      g_realCloseSocket(accepted);
    }
  }
  return 0;
}

bool StartProxyListener() {
  g_proxyListen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (g_proxyListen == INVALID_SOCKET) return false;

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = 0; // Ephemeral port so it never collides with Host's :6198
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (g_realBind(g_proxyListen, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
    g_realCloseSocket(g_proxyListen);
    g_proxyListen = INVALID_SOCKET;
    return false;
  }
  int addrLen = sizeof(addr);
  if (getsockname(g_proxyListen, reinterpret_cast<sockaddr*>(&addr), &addrLen) == SOCKET_ERROR) {
    g_realCloseSocket(g_proxyListen);
    g_proxyListen = INVALID_SOCKET;
    return false;
  }
  g_proxyPort = ntohs(addr.sin_port);
  if (listen(g_proxyListen, 16) == SOCKET_ERROR) {
    g_realCloseSocket(g_proxyListen);
    g_proxyListen = INVALID_SOCKET;
    return false;
  }
  HANDLE t = CreateThread(nullptr, 0, ProxyAcceptThread, nullptr, 0, nullptr);
  if (t) CloseHandle(t);
  Log("Local TCP proxy listening on 127.0.0.1:%u", g_proxyPort);
  return true;
}

void CloseAllInjectSockets() {
  std::lock_guard<std::mutex> lock(g_injectSockMutex);
  for (auto& kv : g_injectSockets) {
    g_realCloseSocket(kv.second);
  }
  g_injectSockets.clear();
}

SOCKET GetOrCreateInjectSocket(unsigned char peerId, unsigned short port) {
  unsigned int key = (static_cast<unsigned int>(peerId) << 16) | port;
  {
    std::lock_guard<std::mutex> lock(g_injectSockMutex);
    auto it = g_injectSockets.find(key);
    if (it != g_injectSockets.end()) return it->second;
  }

  SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (s == INVALID_SOCKET) return INVALID_SOCKET;

  BOOL reuse = TRUE;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

  // Bind source to 127.0.0.<peerId> so AVS2/LibComm sees a distinct peer IP via recvfrom()
  sockaddr_in src{};
  src.sin_family = AF_INET;
  src.sin_port = htons(port);
  src.sin_addr.s_addr = htonl((127UL << 24) | peerId);
  if (g_realBind(s, reinterpret_cast<sockaddr*>(&src), sizeof(src)) == SOCKET_ERROR) {
    src.sin_port = 0;
    g_realBind(s, reinterpret_cast<sockaddr*>(&src), sizeof(src));
  }

  std::lock_guard<std::mutex> lock(g_injectSockMutex);
  auto it = g_injectSockets.find(key);
  if (it != g_injectSockets.end()) {
    g_realCloseSocket(s);
    return it->second;
  }
  g_injectSockets[key] = s;
  return s;
}

void InvalidateInjectSocket(unsigned char peerId, unsigned short port, SOCKET badSock) {
  unsigned int key = (static_cast<unsigned int>(peerId) << 16) | port;
  std::lock_guard<std::mutex> lock(g_injectSockMutex);
  auto it = g_injectSockets.find(key);
  if (it != g_injectSockets.end() && it->second == badSock) {
    g_realCloseSocket(it->second);
    g_injectSockets.erase(it);
  }
}

void InjectUdpFromVirtualPeer(unsigned char peerId, unsigned short port, const unsigned char* data, size_t len) {
  if (peerId < 2 || peerId > 254 || len == 0) return;
  SOCKET s = GetOrCreateInjectSocket(peerId, port);
  if (s == INVALID_SOCKET) return;

  unsigned long destIp = 0;
  if (port == AVS_UDP_PORT_1) destIp = g_udpBindIp5854.load();
  else if (port == AVS_UDP_PORT_2) destIp = g_udpBindIp5924.load();
  else if (port == LIBCOMM_TCP_PORT) destIp = g_udpBindIp5700.load();
  else destIp = g_udpBindIp6198.load();
  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(port);
  dst.sin_addr.s_addr = (destIp != 0) ? destIp : htonl(INADDR_LOOPBACK);

  int sent = g_realSendTo(s, reinterpret_cast<const char*>(data), static_cast<int>(len), 0,
                          reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
  if (sent == SOCKET_ERROR) {
    InvalidateInjectSocket(peerId, port, s);
  }
  bool shouldLog = false;
  if (port == LIBCOMM_UDP_PORT) shouldLog = (g_udp6198RxLogCount.fetch_add(1) < 10);
  else if (port == LIBCOMM_TCP_PORT) shouldLog = (g_udp5700RxLogCount.fetch_add(1) < 10);
  else shouldLog = (g_udpRxLogCount.fetch_add(1) < 10);
  if (shouldLog) {
    Log("UDP RX peer=%u port=%u len=%zu -> inject=%d", peerId, port, len, sent);
  }
}

void SendTaggedUdpBroadcast(unsigned short port, const unsigned char* data, size_t len);

void ReplayCachedBeacons(bool include5854) {
  std::vector<unsigned char> b5854;
  std::vector<unsigned char> b5924;
  {
    std::lock_guard<std::mutex> lock(g_beaconMutex);
    if (include5854) b5854 = g_lastBeacon5854;
    b5924 = g_lastBeacon5924;
  }
  if (!b5854.empty()) SendTaggedUdpBroadcast(AVS_UDP_PORT_1, b5854.data(), b5854.size());
  if (!b5924.empty()) SendTaggedUdpBroadcast(AVS_UDP_PORT_2, b5924.data(), b5924.size());
}

bool HandleHelloAck(const std::vector<unsigned char>& payload) {
  std::string text(reinterpret_cast<const char*>(payload.data()), payload.size());
  Log("HELLO_ACK: %s", text.c_str());
  bool ok = (text.find("\"ok\":true") != std::string::npos) ||
            (text.find("\"ok\": true") != std::string::npos);
  if (ok) {
    size_t pos = text.find("\"peerId\":");
    if (pos != std::string::npos) {
      int pid = atoi(text.c_str() + pos + 9);
      if (pid >= 2 && pid <= 254) g_myPeerId.store(static_cast<unsigned char>(pid));
    }
  }
  g_authenticated.store(ok);
  return ok;
}

DWORD WINAPI RelayThread(LPVOID) {
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);

  if (!StartProxyListener()) {
    Log("Failed to start local TCP proxy listener");
    return 0;
  }

  DWORD backoffMs = 1000;
  bool loggedWaitingOff = false;
  while (g_running.load()) {
    std::string activeRoom;
    int activeSide = 1;
    if (!ReadActiveRoomAndSide(&activeRoom, &activeSide)) {
      if (!loggedWaitingOff) {
        Log("Waiting for TEST -> NETWORK OPTIONS -> PAIRING GROUP (currently OFF or initializing)...");
        loggedWaitingOff = true;
      }
      Sleep(500);
      continue;
    }
    loggedWaitingOff = false;

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
      Sleep(backoffMs);
      continue;
    }

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%u", g_config.port);
    if (getaddrinfo(g_config.host.c_str(), portStr, &hints, &res) != 0 || !res) {
      g_realCloseSocket(sock);
      Sleep(backoffMs);
      if (backoffMs < 5000) backoffMs += 1000;
      continue;
    }

    if (res->ai_family == AF_INET) {
      g_relayServerIp.store(reinterpret_cast<const sockaddr_in*>(res->ai_addr)->sin_addr.S_un.S_addr);
    }
    int connRes = g_realConnect(sock, res->ai_addr, static_cast<int>(res->ai_addrlen));
    freeaddrinfo(res);
    if (connRes == SOCKET_ERROR) {
      g_realCloseSocket(sock);
      Sleep(backoffMs);
      if (backoffMs < 5000) backoffMs += 1000;
      continue;
    }

    backoffMs = 1000;
    sockaddr_in localName{};
    int localLen = sizeof(localName);
    if (getsockname(sock, reinterpret_cast<sockaddr*>(&localName), &localLen) == 0 &&
        localName.sin_family == AF_INET) {
      g_localLanIp.store(localName.sin_addr.S_un.S_addr);
    }
    BOOL nodelay = TRUE;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
    BOOL keepalive = TRUE;
    setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&keepalive), sizeof(keepalive));
    {
      std::lock_guard<std::mutex> lock(g_relaySendMutex);
      g_relaySocket = sock;
    }
    g_authenticated.store(false);

    char hello[1024];
    snprintf(hello, sizeof(hello),
             "{\"pcbid\":\"%s\",\"room\":\"%s\",\"side\":%d,\"name\":\"%s\"}",
             JsonEscape(g_config.pcbid).c_str(),
             JsonEscape(activeRoom).c_str(),
             activeSide,
             JsonEscape(g_config.name).c_str());
    SendRelayFrame(FRAME_HELLO, reinterpret_cast<const unsigned char*>(hello), strlen(hello));
    Log("Connected to relay %s:%u (room=%s side=%d)",
        g_config.host.c_str(), g_config.port, activeRoom.c_str(), activeSide);

    u_long nonblocking = 1;
    ioctlsocket(sock, FIONBIO, &nonblocking);

    DWORD lastPing = GetTickCount();
    DWORD lastActivity = lastPing;
    DWORD lastMenuPoll = lastPing;
    std::vector<unsigned char> readBuffer;
    bool connectionOk = true;

    while (g_running.load() && connectionOk) {
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(sock, &rfds);
      timeval tv{ 0, 50000 };
      int sel = select(0, &rfds, nullptr, nullptr, &tv);
      if (sel < 0) {
        connectionOk = false;
        break;
      }
      if (sel > 0) {
        char buf[8192];
        int received = g_realRecv(sock, buf, sizeof(buf), 0);
        if (received <= 0) {
          if (received == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            // Spurious wakeup
          } else {
            connectionOk = false;
            break;
          }
        } else {
          lastActivity = GetTickCount();
          readBuffer.insert(readBuffer.end(),
                            reinterpret_cast<unsigned char*>(buf),
                            reinterpret_cast<unsigned char*>(buf) + received);
        }
      }

      while (readBuffer.size() >= 5) {
        unsigned int length = (static_cast<unsigned int>(readBuffer[1]) << 24) |
                              (static_cast<unsigned int>(readBuffer[2]) << 16) |
                              (static_cast<unsigned int>(readBuffer[3]) << 8)  |
                              static_cast<unsigned int>(readBuffer[4]);
        if (length > FRAME_MAX) {
          Log("Oversized frame (%u bytes) from relay; disconnecting", length);
          connectionOk = false;
          break;
        }
        if (readBuffer.size() < 5 + length) break;

        unsigned char type = readBuffer[0];
        std::vector<unsigned char> payload(readBuffer.begin() + 5, readBuffer.begin() + 5 + length);
        readBuffer.erase(readBuffer.begin(), readBuffer.begin() + 5 + length);

        if (type == FRAME_HELLO_ACK) {
          if (!HandleHelloAck(payload)) {
            connectionOk = false;
            break;
          }
          {
            std::lock_guard<std::mutex> lock(g_beaconMutex);
            g_seenPeers.clear();
          }
          // Immediately announce ourselves using cached boot/pairing beacons
          ReplayCachedBeacons(true);
        } else if (type == FRAME_UDP_BCAST && payload.size() > 1) {
          unsigned char srcPeerId = payload[0];
          g_lastSeenUdpPeerId.store(srcPeerId);
          const unsigned char* body = payload.data() + 1;
          size_t bodyLen = payload.size() - 1;
          unsigned short udpPort = LIBCOMM_UDP_PORT;
          if (bodyLen > 4 && body[0] == ((UDP_TAG_MAGIC >> 8) & 0xff) && body[1] == (UDP_TAG_MAGIC & 0xff)) {
            udpPort = static_cast<unsigned short>((static_cast<unsigned short>(body[2]) << 8) | body[3]);
            body += 4;
            bodyLen -= 4;
          }
          InjectUdpFromVirtualPeer(srcPeerId, udpPort, body, bodyLen);
          // First time we hear from a newly-joined peer, immediately reply with our latest 5924 beacon
          if (udpPort == AVS_UDP_PORT_1 || udpPort == AVS_UDP_PORT_2) {
            bool isNewPeer = false;
            {
              std::lock_guard<std::mutex> lock(g_beaconMutex);
              isNewPeer = g_seenPeers.insert(srcPeerId).second;
            }
            if (isNewPeer) {
              ReplayCachedBeacons(false);
            }
          }
        } else if (type == FRAME_TCP_OPEN && payload.size() >= 5) {
          unsigned int streamId = (static_cast<unsigned int>(payload[0]) << 24) |
                                  (static_cast<unsigned int>(payload[1]) << 16) |
                                  (static_cast<unsigned int>(payload[2]) << 8)  |
                                  static_cast<unsigned int>(payload[3]);
          unsigned char openerPeerId = payload[4];
          SOCKET local = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
          if (local != INVALID_SOCKET && openerPeerId >= 2 && openerPeerId <= 254) {
            // Bind source to 127.0.0.<openerPeerId> so Host's LibComm sees a distinct virtual peer IP
            sockaddr_in src{};
            src.sin_family = AF_INET;
            src.sin_port = 0;
            src.sin_addr.s_addr = htonl((127UL << 24) | openerPeerId);
            g_realBind(local, reinterpret_cast<sockaddr*>(&src), sizeof(src));
          }
          unsigned long hostIp = g_libcommTcpBindIp.load();
          sockaddr_in dst{};
          dst.sin_family = AF_INET;
          dst.sin_port = htons(LIBCOMM_TCP_PORT);
          dst.sin_addr.s_addr = (hostIp != 0) ? hostIp : htonl(INADDR_LOOPBACK);

          bool ok = (local != INVALID_SOCKET) &&
                    (g_realConnect(local, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) != SOCKET_ERROR);
          unsigned char ack[5] = {
            payload[0], payload[1], payload[2], payload[3],
            static_cast<unsigned char>(ok ? 1 : 0),
          };
          SendRelayFrame(FRAME_TCP_OPEN_ACK, ack, 5);

          if (!ok) {
            if (local != INVALID_SOCKET) g_realCloseSocket(local);
            Log("Host TCP_OPEN stream=%u (peer=%u) failed to connect to local :%u (err=%d)",
                streamId, openerPeerId, LIBCOMM_TCP_PORT, WSAGetLastError());
            continue;
          }
          Log("Host TCP_OPEN stream=%u (peer=%u) connected to local :%u",
              streamId, openerPeerId, LIBCOMM_TCP_PORT);

          BOOL nd = TRUE;
          setsockopt(local, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nd), sizeof(nd));
          {
            std::lock_guard<std::mutex> lock(g_streamMutex);
            g_streams[streamId] = local;
          }
          auto* args = new StreamPumpArgs{ streamId, local };
          HANDLE t = CreateThread(nullptr, 0, StreamPumpThread, args, 0, nullptr);
          if (t) CloseHandle(t);
          else {
            delete args;
            std::lock_guard<std::mutex> lock(g_streamMutex);
            g_streams.erase(streamId);
            g_realCloseSocket(local);
            SendTcpClose(streamId);
          }
        } else if (type == FRAME_TCP_OPEN_ACK && payload.size() >= 5) {
          unsigned int streamId = (static_cast<unsigned int>(payload[0]) << 24) |
                                  (static_cast<unsigned int>(payload[1]) << 16) |
                                  (static_cast<unsigned int>(payload[2]) << 8)  |
                                  static_cast<unsigned int>(payload[3]);
          unsigned char ok = payload[4];
          if (!ok) {
            SOCKET s = INVALID_SOCKET;
            {
              std::lock_guard<std::mutex> lock(g_streamMutex);
              auto it = g_streams.find(streamId);
              if (it != g_streams.end()) {
                s = it->second;
                g_streams.erase(it);
              }
            }
            if (s != INVALID_SOCKET) {
              shutdown(s, SD_BOTH);
              g_realCloseSocket(s);
            }
          }
        } else if (type == FRAME_TCP_DATA && payload.size() > 4) {
          unsigned int streamId = (static_cast<unsigned int>(payload[0]) << 24) |
                                  (static_cast<unsigned int>(payload[1]) << 16) |
                                  (static_cast<unsigned int>(payload[2]) << 8)  |
                                  static_cast<unsigned int>(payload[3]);
          unsigned char myId = g_myPeerId.load();
          unsigned long lanNet = g_localLanIp.load();
          AvsCrc16Fn crcFn = (myId >= 2 && lanNet != 0) ? ResolveAvsCrc16() : nullptr;
          if (crcFn && payload.size() >= 16) {
            unsigned long lanHost = ntohl(lanNet);
            unsigned char vNet[4]  = { 127, 0, 0, myId };
            unsigned char vHost[4] = { myId, 0, 0, 127 };
            unsigned char lNet[4]  = {
              static_cast<unsigned char>((lanHost >> 24) & 0xff),
              static_cast<unsigned char>((lanHost >> 16) & 0xff),
              static_cast<unsigned char>((lanHost >> 8) & 0xff),
              static_cast<unsigned char>(lanHost & 0xff),
            };
            unsigned char lHost[4] = { lNet[3], lNet[2], lNet[1], lNet[0] };

            // Walk framed LibComm TCP packets ("MDX\0" + u32 type + u16 BE totalLen + u16 BE crc16)
            size_t pos = 4;
            while (pos + 12 <= payload.size()) {
              unsigned char* pkt = payload.data() + pos;
              if (pkt[0] != 'M' || pkt[1] != 'D' || pkt[2] != 'X' || pkt[3] != 0) break;
              size_t pktLen = (static_cast<size_t>(pkt[8]) << 8) | pkt[9];
              if (pktLen < 12 || pos + pktLen > payload.size()) break;

              int rewrites = 0;
              for (size_t i = 12; i + 4 <= pktLen; ++i) {
                if (memcmp(pkt + i, vNet, 4) == 0) {
                  memcpy(pkt + i, lNet, 4);
                  ++rewrites;
                  i += 3;
                } else if (memcmp(pkt + i, vHost, 4) == 0) {
                  memcpy(pkt + i, lHost, 4);
                  ++rewrites;
                  i += 3;
                }
              }
              if (rewrites > 0) {
                pkt[10] = 0;
                pkt[11] = 0;
                unsigned short crc = crcFn(0, pkt, static_cast<unsigned int>(pktLen));
                pkt[10] = static_cast<unsigned char>((crc >> 8) & 0xff);
                pkt[11] = static_cast<unsigned char>(crc & 0xff);
                Log("Rewrote virtual IP 127.0.0.%u -> %u.%u.%u.%u + CRC16=0x%04X (stream=%u pktLen=%zu count=%d)",
                    myId, lNet[0], lNet[1], lNet[2], lNet[3], crc, streamId, pktLen, rewrites);
              }
              pos += pktLen;
            }
          }
          SOCKET s = INVALID_SOCKET;
          {
            std::lock_guard<std::mutex> lock(g_streamMutex);
            auto it = g_streams.find(streamId);
            if (it != g_streams.end()) s = it->second;
          }
          if (s != INVALID_SOCKET) {
            if (!SendAllRaw(s, payload.data() + 4, payload.size() - 4)) {
              shutdown(s, SD_BOTH);
            }
          }
        } else if (type == FRAME_TCP_CLOSE && payload.size() >= 4) {
          unsigned int streamId = (static_cast<unsigned int>(payload[0]) << 24) |
                                  (static_cast<unsigned int>(payload[1]) << 16) |
                                  (static_cast<unsigned int>(payload[2]) << 8)  |
                                  static_cast<unsigned int>(payload[3]);
          SOCKET s = INVALID_SOCKET;
          {
            std::lock_guard<std::mutex> lock(g_streamMutex);
            auto it = g_streams.find(streamId);
            if (it != g_streams.end()) {
              s = it->second;
              g_streams.erase(it);
            }
          }
          if (s != INVALID_SOCKET) {
            shutdown(s, SD_BOTH);
            g_realCloseSocket(s);
          }
        } else if (type == FRAME_PING) {
          SendRelayFrame(FRAME_PONG, nullptr, 0);
        } else if (type == FRAME_PONG) {
          // Heartbeat acknowledged
        }
      }

      DWORD now = GetTickCount();
      if ((g_config.autoRoom || g_config.autoSide) && (now - lastMenuPoll >= 1500)) {
        lastMenuPoll = now;
        std::string curRoom;
        int curSide = 1;
        if (!ReadActiveRoomAndSide(&curRoom, &curSide)) {
          Log("PAIRING GROUP set to OFF; disconnecting from relay");
          connectionOk = false;
          break;
        }
        if (curRoom != activeRoom || curSide != activeSide) {
          Log("Test Menu changed (room %s->%s, side %d->%d); reconnecting",
              activeRoom.c_str(), curRoom.c_str(), activeSide, curSide);
          connectionOk = false;
          break;
        }
      }
      if (now - lastPing >= PING_INTERVAL_MS) {
        if (!SendRelayFrame(FRAME_PING, nullptr, 0)) {
          connectionOk = false;
          break;
        }
        lastPing = now;
      }
      if (now - lastActivity >= IDLE_TIMEOUT_MS) {
        Log("Relay connection timed out (no activity for %ums)", IDLE_TIMEOUT_MS);
        connectionOk = false;
        break;
      }
    }

    g_authenticated.store(false);
    {
      std::lock_guard<std::mutex> lock(g_relaySendMutex);
      if (g_relaySocket == sock) g_relaySocket = INVALID_SOCKET;
    }
    g_realCloseSocket(sock);
    CloseAllStreams();
    CloseAllInjectSockets();
    Log("Disconnected from relay; reconnecting in %ums", backoffMs);
    Sleep(backoffMs);
  }
  return 0;
}

unsigned short GetPort(const sockaddr* address) {
  if (!address || address->sa_family != AF_INET) return 0;
  return ntohs(reinterpret_cast<const sockaddr_in*>(address)->sin_port);
}

bool IsRelayUdpPort(unsigned short port) {
  return port == AVS_UDP_PORT_1 || port == AVS_UDP_PORT_2 ||
         port == LIBCOMM_UDP_PORT || port == LIBCOMM_TCP_PORT;
}

bool IsBroadcastAddr(const sockaddr* address) {
  if (!address || address->sa_family != AF_INET) return false;
  unsigned long ip = ntohl(reinterpret_cast<const sockaddr_in*>(address)->sin_addr.S_un.S_addr);
  return ip == INADDR_BROADCAST || (ip & 0xff) == 255 || ((ip >> 28) == 0xE);
}

void SendTaggedUdpBroadcast(unsigned short port, const unsigned char* data, size_t len) {
  if (len == 0 || len + 5 > FRAME_MAX) return;
  // Cache latest AVS2 pairing beacons even before HELLO_ACK so boot broadcasts are never lost
  if (port == AVS_UDP_PORT_1 || port == AVS_UDP_PORT_2) {
    std::lock_guard<std::mutex> lock(g_beaconMutex);
    if (port == AVS_UDP_PORT_1) g_lastBeacon5854.assign(data, data + len);
    else g_lastBeacon5924.assign(data, data + len);
  }
  if (!g_authenticated.load()) return;
  std::vector<unsigned char> payload(4 + len);
  payload[0] = static_cast<unsigned char>((UDP_TAG_MAGIC >> 8) & 0xff);
  payload[1] = static_cast<unsigned char>(UDP_TAG_MAGIC & 0xff);
  payload[2] = static_cast<unsigned char>((port >> 8) & 0xff);
  payload[3] = static_cast<unsigned char>(port & 0xff);
  memcpy(payload.data() + 4, data, len);
  bool shouldLog = false;
  if (port == LIBCOMM_UDP_PORT) shouldLog = (g_udp6198TxLogCount.fetch_add(1) < 10);
  else if (port == LIBCOMM_TCP_PORT) shouldLog = (g_udp5700TxLogCount.fetch_add(1) < 10);
  else shouldLog = (g_udpTxLogCount.fetch_add(1) < 10);
  if (shouldLog) {
    Log("UDP TX port=%u len=%zu", port, len);
  }
  SendRelayFrame(FRAME_UDP_BCAST, payload.data(), payload.size());
}

unsigned char ExtractVirtualPeerId(const sockaddr* address) {
  if (!address || address->sa_family != AF_INET) return 0;
  unsigned long ip = ntohl(reinterpret_cast<const sockaddr_in*>(address)->sin_addr.S_un.S_addr);
  if ((ip >> 24) == 127) {
    unsigned char last = static_cast<unsigned char>(ip & 0xff);
    if (last >= 2 && last <= 254) return last;
  }
  return 0;
}

extern "C" int WSAAPI HookedBind(SOCKET s, const sockaddr* name, int namelen) {
  int res = g_realBind(s, name, namelen);
  unsigned short port = GetPort(name);
  if (res == 0 && name && name->sa_family == AF_INET && (IsRelayUdpPort(port) || port == LIBCOMM_TCP_PORT)) {
    int sockType = 0;
    int optLen = sizeof(sockType);
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&sockType), &optLen) == 0) {
      unsigned long ip = reinterpret_cast<const sockaddr_in*>(name)->sin_addr.S_un.S_addr;
      if (sockType == SOCK_DGRAM && IsRelayUdpPort(port)) {
        if (port == AVS_UDP_PORT_1) g_udpBindIp5854.store(ip);
        else if (port == AVS_UDP_PORT_2) g_udpBindIp5924.store(ip);
        else if (port == LIBCOMM_TCP_PORT) g_udpBindIp5700.store(ip);
        else g_udpBindIp6198.store(ip);
      } else if (sockType == SOCK_STREAM && port == LIBCOMM_TCP_PORT) {
        g_libcommTcpBindIp.store(ip);
        Log("Captured LibComm TCP bind on port %u", port);
      }
    }
  }
  return res;
}

bool ShouldRelayUdpPacket(unsigned short port, const sockaddr* to, bool* outSuppressLocal) {
  *outSuppressLocal = false;
  if (!g_config.enabled || !IsRelayUdpPort(port) || !to || to->sa_family != AF_INET) return false;
  bool bcast = IsBroadcastAddr(to);
  bool vpeer = ExtractVirtualPeerId(to) != 0;
  if (bcast || vpeer) {
    *outSuppressLocal = vpeer || !g_config.allowLan;
    return true;
  }
  // For LibComm UDP (6198 & 5700), also relay non-loopback unicast when authenticated
  if ((port == LIBCOMM_UDP_PORT || port == LIBCOMM_TCP_PORT) && g_authenticated.load()) {
    unsigned long ip = ntohl(reinterpret_cast<const sockaddr_in*>(to)->sin_addr.S_un.S_addr);
    if ((ip >> 24) != 127 && ip != 0) {
      *outSuppressLocal = !g_config.allowLan;
      return true;
    }
  }
  return false;
}

extern "C" int WSAAPI HookedSendTo(SOCKET s, const char* buf, int len, int flags,
                                   const sockaddr* to, int tolen) {
  unsigned short port = GetPort(to);
  bool suppressLocal = false;
  if (ShouldRelayUdpPacket(port, to, &suppressLocal)) {
    if (len > 0) {
      SendTaggedUdpBroadcast(port, reinterpret_cast<const unsigned char*>(buf), static_cast<size_t>(len));
    }
    if (suppressLocal) return len;
  }
  return g_realSendTo(s, buf, len, flags, to, tolen);
}

extern "C" int WSAAPI HookedWsaSendTo(SOCKET s, LPWSABUF buffers, DWORD bufferCount,
                                      LPDWORD bytesSent, DWORD flags, const sockaddr* to,
                                      int tolen, LPWSAOVERLAPPED overlapped,
                                      LPWSAOVERLAPPED_COMPLETION_ROUTINE completion) {
  unsigned short port = GetPort(to);
  bool suppressLocal = false;
  if (ShouldRelayUdpPacket(port, to, &suppressLocal)) {
    size_t total = 0;
    for (DWORD i = 0; i < bufferCount; ++i) total += buffers[i].len;
    if (total > 0 && total + 5 <= FRAME_MAX) {
      std::vector<unsigned char> payload(total);
      size_t off = 0;
      for (DWORD i = 0; i < bufferCount; ++i) {
        memcpy(payload.data() + off, buffers[i].buf, buffers[i].len);
        off += buffers[i].len;
      }
      SendTaggedUdpBroadcast(port, payload.data(), payload.size());
    }
    if (suppressLocal) {
      if (bytesSent) *bytesSent = static_cast<DWORD>(total);
      return 0;
    }
  }
  return g_realWsaSendTo(s, buffers, bufferCount, bytesSent, flags, to, tolen, overlapped, completion);
}

bool ShouldRedirectConnect(const sockaddr* address, unsigned char* outTargetPeerId) {
  if (!g_config.enabled || !g_authenticated.load() || g_proxyPort == 0) return false;
  if (!address || address->sa_family != AF_INET) return false;
  if (GetPort(address) != LIBCOMM_TCP_PORT) return false;

  const auto* sin = reinterpret_cast<const sockaddr_in*>(address);
  unsigned long netIp = sin->sin_addr.S_un.S_addr;
  unsigned long hostIp = ntohl(netIp);
  if (netIp == g_relayServerIp.load() && netIp != 0) return false;
  if (hostIp == INADDR_LOOPBACK) return false;

  unsigned char peerId = ExtractVirtualPeerId(address);
  if (peerId == 0) {
    peerId = g_lastSeenUdpPeerId.load();
  }
  *outTargetPeerId = peerId;
  Log("Redirecting TCP connect %u.%u.%u.%u:%u -> relay peer=%u",
      (hostIp >> 24) & 0xff, (hostIp >> 16) & 0xff, (hostIp >> 8) & 0xff, hostIp & 0xff,
      LIBCOMM_TCP_PORT, peerId);
  return true;
}

extern "C" int WSAAPI HookedConnect(SOCKET s, const sockaddr* address, int namelen) {
  unsigned char targetPeerId = 0;
  if (ShouldRedirectConnect(address, &targetPeerId)) {
    {
      std::lock_guard<std::mutex> lock(g_pendingMutex);
      g_pendingTargets.push_back(targetPeerId);
    }
    sockaddr_in proxy{};
    proxy.sin_family = AF_INET;
    proxy.sin_port = htons(g_proxyPort);
    proxy.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return g_realConnect(s, reinterpret_cast<sockaddr*>(&proxy), sizeof(proxy));
  }
  return g_realConnect(s, address, namelen);
}

extern "C" int WSAAPI HookedWsaConnect(SOCKET s, const sockaddr* address, int namelen,
                                       LPWSABUF callerData, LPWSABUF calleeData,
                                       LPQOS sqos, LPQOS gqos) {
  unsigned char targetPeerId = 0;
  if (ShouldRedirectConnect(address, &targetPeerId)) {
    {
      std::lock_guard<std::mutex> lock(g_pendingMutex);
      g_pendingTargets.push_back(targetPeerId);
    }
    sockaddr_in proxy{};
    proxy.sin_family = AF_INET;
    proxy.sin_port = htons(g_proxyPort);
    proxy.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return g_realWsaConnect(s, reinterpret_cast<sockaddr*>(&proxy), sizeof(proxy),
                            callerData, calleeData, sqos, gqos);
  }
  return g_realWsaConnect(s, address, namelen, callerData, calleeData, sqos, gqos);
}

struct HookEntry {
  const char* name;
  FARPROC address;
  FARPROC hook;
};

void PatchIatModule(HMODULE module, const std::vector<HookEntry>& hooks) {
  if (!module || module == g_selfModule || module == g_ws2Module) return;
  BYTE* base = reinterpret_cast<BYTE*>(module);
  auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
  if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
  auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE) return;
  IMAGE_DATA_DIRECTORY& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if (!dir.VirtualAddress) return;

  auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
  while (descriptor->Name) {
    const char* dllName = reinterpret_cast<const char*>(base + descriptor->Name);
    if (_stricmp(dllName, "ws2_32.dll") == 0) {
      auto* firstThunk = reinterpret_cast<IMAGE_THUNK_DATA*>(base + descriptor->FirstThunk);
      int patched = 0;
      for (; firstThunk->u1.Function; ++firstThunk) {
        FARPROC current = reinterpret_cast<FARPROC>(firstThunk->u1.Function);
        for (const HookEntry& hook : hooks) {
          if (!hook.address || current != hook.address) continue;
          DWORD oldProtect = 0;
          if (VirtualProtect(&firstThunk->u1.Function, sizeof(FARPROC), PAGE_EXECUTE_READWRITE, &oldProtect)) {
            firstThunk->u1.Function = reinterpret_cast<ULONG_PTR>(hook.hook);
            VirtualProtect(&firstThunk->u1.Function, sizeof(FARPROC), oldProtect, &oldProtect);
            ++patched;
          }
          break;
        }
      }
      if (patched > 0) {
        char modPath[MAX_PATH] = {};
        GetModuleFileNameA(module, modPath, MAX_PATH);
        const char* baseName = strrchr(modPath, '\\');
        Log("Patched %d ws2_32 IAT slot(s) in %s", patched, baseName ? baseName + 1 : modPath);
      }
    }
    ++descriptor;
  }
}

void PatchIat() {
  HMODULE modules[512];
  DWORD needed = 0;
  if (!EnumProcessModules(GetCurrentProcess(), modules, sizeof(modules), &needed)) return;
  DWORD count = needed / sizeof(HMODULE);
  if (count > 512) count = 512;

  std::vector<HookEntry> hooks = {
    { "bind",       reinterpret_cast<FARPROC>(g_realBind),       reinterpret_cast<FARPROC>(HookedBind) },
    { "sendto",     reinterpret_cast<FARPROC>(g_realSendTo),     reinterpret_cast<FARPROC>(HookedSendTo) },
    { "WSASendTo",  reinterpret_cast<FARPROC>(g_realWsaSendTo),  reinterpret_cast<FARPROC>(HookedWsaSendTo) },
    { "connect",    reinterpret_cast<FARPROC>(g_realConnect),    reinterpret_cast<FARPROC>(HookedConnect) },
    { "WSAConnect", reinterpret_cast<FARPROC>(g_realWsaConnect), reinterpret_cast<FARPROC>(HookedWsaConnect) },
  };
  for (DWORD i = 0; i < count; ++i) PatchIatModule(modules[i], hooks);
}

DWORD WINAPI HookThread(LPVOID) {
  while (g_running.load()) {
    PatchIat();
    Sleep(1000);
  }
  return 0;
}

DWORD WINAPI InitThread(LPVOID) {
  LoadConfig();
  if (!g_config.enabled) return 0;

  g_ws2Module = LoadLibraryA("ws2_32.dll");
  if (!g_ws2Module) return 0;

  g_realBind        = reinterpret_cast<BindFn>(GetProcAddress(g_ws2Module, "bind"));
  g_realSendTo      = reinterpret_cast<SendToFn>(GetProcAddress(g_ws2Module, "sendto"));
  g_realWsaSendTo   = reinterpret_cast<WsaSendToFn>(GetProcAddress(g_ws2Module, "WSASendTo"));
  g_realConnect     = reinterpret_cast<ConnectFn>(GetProcAddress(g_ws2Module, "connect"));
  g_realWsaConnect  = reinterpret_cast<WsaConnectFn>(GetProcAddress(g_ws2Module, "WSAConnect"));
  g_realSend        = reinterpret_cast<SendFn>(GetProcAddress(g_ws2Module, "send"));
  g_realRecv        = reinterpret_cast<RecvFn>(GetProcAddress(g_ws2Module, "recv"));
  g_realCloseSocket = reinterpret_cast<CloseSocketFn>(GetProcAddress(g_ws2Module, "closesocket"));

  if (!g_realBind || !g_realSendTo || !g_realConnect || !g_realSend || !g_realRecv || !g_realCloseSocket) {
    Log("Failed to resolve required ws2_32.dll exports");
    return 0;
  }

  Log("bpl_relay initializing (host=%s:%u room=%s allow_lan=%d)",
      g_config.host.c_str(), g_config.port, g_config.room.c_str(), g_config.allowLan ? 1 : 0);

  PatchIat();
  HANDLE hHook = CreateThread(nullptr, 0, HookThread, nullptr, 0, nullptr);
  if (hHook) CloseHandle(hHook);
  HANDLE hRelay = CreateThread(nullptr, 0, RelayThread, nullptr, 0, nullptr);
  if (hRelay) CloseHandle(hRelay);
  return 0;
}

} // namespace

extern "C" __declspec(dllexport) BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved) {
  (void)reserved;
  if (reason == DLL_PROCESS_ATTACH) {
    g_selfModule = module;
    DisableThreadLibraryCalls(module);
    HANDLE t = CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
    if (t) CloseHandle(t);
  } else if (reason == DLL_PROCESS_DETACH) {
    g_running.store(false);
    if (g_logFile) {
      fclose(g_logFile);
      g_logFile = nullptr;
    }
  }
  return TRUE;
}
