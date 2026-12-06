//! Loopback peer ownership checks for the local relays.
//!
//! The local SOCKS5 relays listen on `127.0.0.1` without SOCKS authentication because neither
//! Chroma nor Junglefox can authenticate to a SOCKS5 proxy. On Windows the loopback interface
//! is shared by every logon session on the machine, so any other local user could otherwise
//! borrow the profile's paid proxy credentials or SSH tunnel. These helpers map a loopback
//! socket back to its owning process (via the IP Helper TCP/UDP owner tables) and compare that
//! process's token user SID with the engine's own user SID.
//!
//! Every failure (no matching table row, ambiguous rows, process gone, access denied, ...)
//! fails closed and returns `false`. On non-Windows platforms the checks return `true`.

use std::net::{IpAddr, SocketAddr};

/// Returns `true` only when the process that owns the client side of an accepted loopback TCP
/// connection runs as the same OS user as the current process.
///
/// - `listener_local`: the local address of the accepted connection (`TcpStream::local_addr()`),
///   i.e. the relay's listening endpoint. An unspecified IP matches any local IP on that port.
/// - `peer`: the remote address of the accepted connection (`TcpStream::peer_addr()`).
///
/// On Windows this looks up the TCP owner table (`GetExtendedTcpTable`, IPv4 and IPv6) for the
/// row whose local endpoint is `peer` and whose remote endpoint is `listener_local`, then opens
/// the owning process with `PROCESS_QUERY_LIMITED_INFORMATION`, reads its `TokenUser` SID and
/// compares it with `EqualSid` against the current process's user SID. Any failure => `false`.
/// On non-Windows platforms this always returns `true`.
pub fn loopback_peer_is_same_user(listener_local: SocketAddr, peer: SocketAddr) -> bool {
    #[cfg(windows)]
    {
        imp::tcp_peer_is_same_user(listener_local, peer)
    }
    #[cfg(not(windows))]
    {
        let _ = (listener_local, peer);
        true
    }
}

/// Returns `true` only when the local UDP socket bound to `src` (the source address of a
/// datagram received on a loopback relay socket) is owned by a process running as the same OS
/// user as the current process. Every UDP owner-table row that could own `src` (exact address
/// or wildcard bind on the same port) must belong to the same user (fail closed on ambiguity).
/// On non-Windows platforms this always returns `true`.
pub fn loopback_udp_peer_is_same_user(src: SocketAddr) -> bool {
    #[cfg(windows)]
    {
        imp::udp_peer_is_same_user(src)
    }
    #[cfg(not(windows))]
    {
        let _ = src;
        true
    }
}

// ---------------------------------------------------------------------------------------------
// Batched, bounded owner checks for async callers.
//
// One owner check reads the whole system TCP (or UDP) owner table, which costs milliseconds on a
// machine with thousands of connections. Running one `spawn_blocking` per accepted connection let
// any local process (including another OS user, rejected only after the lookup) turn a connect
// flood into hundreds of tokio blocking-pool threads, starving the API peer guard and the cookie
// / store jobs that share that pool. The async entry points below instead queue the check on ONE
// dedicated checker thread: every batch reads each owner table once and answers all pending
// queries from it.
//
// Saturation never turns into a verdict. A caller that finds all `PEER_CHECK_QUEUE_CAPACITY` slots
// taken waits (FIFO) for a free slot for up to `PEER_CHECK_ADMISSION_WAIT`; if it still gets none, or
// the checker does not answer within `PEER_CHECK_REPLY_WAIT`, it runs the check itself on the
// blocking pool, with at most `PEER_CHECK_MAX_DIRECT` such direct checks at a time (further callers
// wait for one). A same-user client is therefore only ever slowed down by a flood, never rejected.
// ---------------------------------------------------------------------------------------------

/// One pending ownership question for the batched checker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerQuery {
    /// Client side of an accepted loopback TCP connection (see [`loopback_peer_is_same_user`]).
    Tcp { listener_local: SocketAddr, peer: SocketAddr },
    /// Source of a datagram received on a loopback UDP socket (see [`loopback_udp_peer_is_same_user`]).
    Udp { src: SocketAddr },
}

/// Result of one ownership check. Only [`PeerOwner::SameUser`] is ever accepted (fail closed); the
/// other two only differ in how a refusal is reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerOwner {
    /// Every owner row belongs to a process running as the current OS user.
    SameUser,
    /// An owning process runs as another OS user (or is System / inaccessible).
    OtherUser,
    /// Not verifiable: no owner row (e.g. the socket was already closed), the owning process is
    /// gone, or an owner table could not be read.
    Unknown,
}

impl PeerOwner {
    pub fn is_same_user(self) -> bool {
        self == PeerOwner::SameUser
    }

    /// Combined verdict of all rows that could own one endpoint (fail closed on ambiguity).
    #[cfg_attr(not(windows), allow(dead_code))]
    fn of_all(verdicts: impl IntoIterator<Item = PeerOwner>) -> PeerOwner {
        let mut any = false;
        let mut unknown = false;
        for v in verdicts {
            any = true;
            match v {
                PeerOwner::OtherUser => return PeerOwner::OtherUser,
                PeerOwner::Unknown => unknown = true,
                PeerOwner::SameUser => {}
            }
        }
        if !any || unknown {
            PeerOwner::Unknown
        } else {
            PeerOwner::SameUser
        }
    }
}

/// Max queries queued on (or being answered by) the checker thread. A caller beyond this waits for a
/// slot (backpressure) instead of being refused.
pub const PEER_CHECK_QUEUE_CAPACITY: usize = 1024;
/// Max queries answered from one snapshot of the owner tables.
const PEER_CHECK_MAX_BATCH: usize = 256;
/// How long a caller waits for a free checker slot before checking directly.
const PEER_CHECK_ADMISSION_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
/// How long a queued caller waits for the checker's answer before checking directly (a wedged
/// checker thread never blocks callers for good).
const PEER_CHECK_REPLY_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
/// Max concurrent direct checks (blocking-pool threads) when the batched checker is saturated.
const PEER_CHECK_MAX_DIRECT: usize = 4;

/// Answer a batch of ownership queries, reading every needed owner table at most once and every
/// owning process's token at most once (blocking). Same verdicts as the single-query functions.
pub fn peers_are_same_user(queries: &[PeerQuery]) -> Vec<bool> {
    peer_owners(queries).into_iter().map(PeerOwner::is_same_user).collect()
}

/// Like [`peers_are_same_user`], but tells a foreign owner apart from an unverifiable one.
pub fn peer_owners(queries: &[PeerQuery]) -> Vec<PeerOwner> {
    #[cfg(windows)]
    {
        imp::batch_owners(queries)
    }
    #[cfg(not(windows))]
    {
        vec![PeerOwner::SameUser; queries.len()]
    }
}

type PeerJob = (
    PeerQuery,
    tokio::sync::OwnedSemaphorePermit,
    tokio::sync::oneshot::Sender<PeerOwner>,
);

/// Number of checks that bypassed the batched checker (diagnostics / tests).
static DIRECT_PEER_CHECKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Answers `PeerJob`s in batches on one dedicated thread. Slots (semaphore permits) bound the
/// number of queued jobs; a job's permit is released only after its answer was sent.
struct PeerChecker {
    slots: std::sync::Arc<tokio::sync::Semaphore>,
    tx: std::sync::mpsc::SyncSender<PeerJob>,
    admission_wait: std::time::Duration,
    reply_wait: std::time::Duration,
}

impl PeerChecker {
    fn new(
        capacity: usize,
        admission_wait: std::time::Duration,
        reply_wait: std::time::Duration,
    ) -> (Self, std::sync::mpsc::Receiver<PeerJob>) {
        // The channel can never be full: it never holds more jobs than there are slots.
        let (tx, rx) = std::sync::mpsc::sync_channel::<PeerJob>(capacity);
        let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(capacity));
        (Self { slots, tx, admission_wait, reply_wait }, rx)
    }

    fn run_worker(rx: std::sync::mpsc::Receiver<PeerJob>) {
        while let Ok(first) = rx.recv() {
            let mut jobs = vec![first];
            while jobs.len() < PEER_CHECK_MAX_BATCH {
                match rx.try_recv() {
                    Ok(j) => jobs.push(j),
                    Err(_) => break,
                }
            }
            let queries: Vec<PeerQuery> = jobs.iter().map(|(q, _, _)| *q).collect();
            let verdicts = std::panic::catch_unwind(|| peer_owners(&queries))
                .unwrap_or_else(|_| vec![PeerOwner::Unknown; queries.len()]);
            for ((_, permit, reply), v) in jobs.into_iter().zip(verdicts) {
                let _ = reply.send(v);
                drop(permit);
            }
        }
    }

    /// The process-wide checker (`None` when its thread could not be started: every check is direct).
    fn global() -> Option<&'static PeerChecker> {
        use std::sync::OnceLock;
        static CHECKER: OnceLock<Option<PeerChecker>> = OnceLock::new();
        CHECKER
            .get_or_init(|| {
                let (checker, rx) =
                    PeerChecker::new(PEER_CHECK_QUEUE_CAPACITY, PEER_CHECK_ADMISSION_WAIT, PEER_CHECK_REPLY_WAIT);
                std::thread::Builder::new()
                    .name("kameleo-peer-check".into())
                    .spawn(move || PeerChecker::run_worker(rx))
                    .ok()
                    .map(|_| checker)
            })
            .as_ref()
    }

    async fn owner(&self, q: PeerQuery) -> PeerOwner {
        // Backpressure: wait (FIFO) for a slot instead of refusing the client.
        if let Ok(Ok(permit)) = tokio::time::timeout(self.admission_wait, self.slots.clone().acquire_owned()).await {
            let (tx, rx) = tokio::sync::oneshot::channel();
            if self.tx.try_send((q, permit, tx)).is_ok() {
                if let Ok(Ok(v)) = tokio::time::timeout(self.reply_wait, rx).await {
                    return v;
                }
            }
        }
        tracing::debug!(?q, "peer owner checker saturated or not answering; checking directly");
        direct_peer_owner(q).await
    }
}

/// Check `q` on the blocking pool, bypassing the batched checker. At most `PEER_CHECK_MAX_DIRECT` run at
/// once (the permit lives inside the blocking closure, so even abandoned callers cannot exceed it);
/// further callers wait for one rather than fail.
async fn direct_peer_owner(q: PeerQuery) -> PeerOwner {
    use std::sync::OnceLock;
    static SLOTS: OnceLock<std::sync::Arc<tokio::sync::Semaphore>> = OnceLock::new();
    let slots = SLOTS
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(PEER_CHECK_MAX_DIRECT)))
        .clone();
    let Ok(permit) = slots.acquire_owned().await else {
        return PeerOwner::Unknown;
    };
    DIRECT_PEER_CHECKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        std::panic::catch_unwind(|| peer_owners(&[q]))
            .ok()
            .and_then(|mut v| v.pop())
            .unwrap_or(PeerOwner::Unknown)
    })
    .await
    .unwrap_or(PeerOwner::Unknown)
}

/// Owner verdict for `q`: queued on the batched checker thread, with backpressure and a direct
/// fallback when it is saturated (see the section comment). Never "fails closed" merely because the
/// checker is busy; a refusal always comes from an actual owner lookup.
pub async fn peer_owner_async(q: PeerQuery) -> PeerOwner {
    #[cfg(not(windows))]
    {
        let _ = q;
        PeerOwner::SameUser
    }
    #[cfg(windows)]
    {
        match PeerChecker::global() {
            Some(checker) => checker.owner(q).await,
            None => direct_peer_owner(q).await,
        }
    }
}

/// `true` only when [`peer_owner_async`] verifies the same OS user.
pub async fn peer_is_same_user_async(q: PeerQuery) -> bool {
    peer_owner_async(q).await.is_same_user()
}

/// Async, batched [`loopback_peer_is_same_user`] (never occupies a tokio blocking-pool thread per call).
pub async fn loopback_peer_is_same_user_async(listener_local: SocketAddr, peer: SocketAddr) -> bool {
    peer_is_same_user_async(PeerQuery::Tcp { listener_local, peer }).await
}

/// Async, batched owner verdict for an accepted loopback TCP connection.
pub async fn loopback_peer_owner_async(listener_local: SocketAddr, peer: SocketAddr) -> PeerOwner {
    peer_owner_async(PeerQuery::Tcp { listener_local, peer }).await
}

/// Async, batched [`loopback_udp_peer_is_same_user`].
pub async fn loopback_udp_peer_is_same_user_async(src: SocketAddr) -> bool {
    peer_is_same_user_async(PeerQuery::Udp { src }).await
}

/// Async, batched owner verdict for the source of a loopback UDP datagram.
pub async fn loopback_udp_peer_owner_async(src: SocketAddr) -> PeerOwner {
    peer_owner_async(PeerQuery::Udp { src }).await
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4.
pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn canonical_addr(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(a.ip()), a.port())
}

/// Pure row-matching rule shared by the Windows implementation and the unit tests:
/// the client's row has `local == peer` and `remote == listener_local` (listener IP may be
/// unspecified, in which case only the port has to match).
fn tcp_row_matches(
    row_local: SocketAddr,
    row_remote: SocketAddr,
    listener_local: SocketAddr,
    peer: SocketAddr,
) -> bool {
    let row_local = canonical_addr(row_local);
    let row_remote = canonical_addr(row_remote);
    let listener_local = canonical_addr(listener_local);
    let peer = canonical_addr(peer);
    if row_local != peer || row_remote.port() != listener_local.port() {
        return false;
    }
    listener_local.ip().is_unspecified() || row_remote.ip() == listener_local.ip()
}

/// A UDP owner row can own `src` when the ports match and the row is bound either to the exact
/// source IP or to the wildcard address of the same family.
fn udp_row_may_own(row_local: SocketAddr, src: SocketAddr) -> bool {
    let row_local = canonical_addr(row_local);
    let src = canonical_addr(src);
    if row_local.port() != src.port() {
        return false;
    }
    row_local.ip() == src.ip()
        || (row_local.ip().is_unspecified() && row_local.is_ipv4() == src.is_ipv4())
        || (row_local.ip().is_unspecified() && row_local.is_ipv6())
}

#[cfg(windows)]
mod imp {
    use super::{canonical_addr, tcp_row_matches, udp_row_may_own, PeerOwner};
    use std::ffi::c_void;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, HANDLE, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, TCP_TABLE_OWNER_PID_CONNECTIONS, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;

    /// 8-byte aligned raw buffer returned by the IP Helper table APIs.
    struct RawTable {
        buf: Vec<u64>,
        len: usize,
    }

    impl RawTable {
        fn bytes(&self) -> &[u8] {
            // SAFETY: `buf` owns at least `len` initialized bytes (len <= buf.len() * 8).
            unsafe { std::slice::from_raw_parts(self.buf.as_ptr().cast::<u8>(), self.len) }
        }
    }

    fn fetch_table(mut call: impl FnMut(*mut c_void, *mut u32) -> u32) -> Option<RawTable> {
        let mut size: u32 = 32 * 1024;
        for _ in 0..8 {
            let words = (size as usize).div_ceil(8).max(1);
            let mut buf: Vec<u64> = vec![0; words];
            let mut sz = (words * 8) as u32;
            let rc = call(buf.as_mut_ptr().cast(), &mut sz);
            if rc == NO_ERROR {
                let len = (sz as usize).min(words * 8);
                return Some(RawTable { buf, len });
            }
            if rc == ERROR_INSUFFICIENT_BUFFER {
                // Connections may be created between the two calls: leave some headroom.
                size = sz.max(size).saturating_add(16 * 1024);
                continue;
            }
            return None;
        }
        None
    }

    /// Decode `dwNumEntries` + rows of type `R` (offset of the row array is `rows_offset`).
    fn rows<R: Copy>(table: &RawTable, rows_offset: usize) -> Option<Vec<R>> {
        let bytes = table.bytes();
        if bytes.len() < 4 {
            return None;
        }
        let n = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let row_size = std::mem::size_of::<R>();
        let needed = n.checked_mul(row_size)?.checked_add(rows_offset)?;
        if needed > bytes.len() {
            return None;
        }
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            // SAFETY: bounds checked above; rows are plain-old-data `repr(C)` structs.
            let row = unsafe {
                std::ptr::read_unaligned(bytes.as_ptr().add(rows_offset + i * row_size).cast::<R>())
            };
            out.push(row);
        }
        Some(out)
    }

    /// `dwLocalPort`/`dwRemotePort`: port in network byte order in the low 16 bits.
    fn port_from_dw(dw: u32) -> u16 {
        u16::from_be(dw as u16)
    }

    /// `dwLocalAddr`/`dwRemoteAddr`: IPv4 address in network byte order (memory order).
    fn ipv4_from_dw(dw: u32) -> Ipv4Addr {
        Ipv4Addr::from(dw.to_ne_bytes())
    }

    fn tcp_table(af: u32, class: i32) -> Option<RawTable> {
        fetch_table(|ptr, sz| unsafe { GetExtendedTcpTable(ptr, sz, 0, af, class, 0) })
    }

    fn udp_table(af: u32) -> Option<RawTable> {
        fetch_table(|ptr, sz| unsafe { GetExtendedUdpTable(ptr, sz, 0, af, UDP_TABLE_OWNER_PID, 0) })
    }

    /// Owning PIDs of every TCP row that represents the client side of `peer -> listener_local`.
    fn tcp_owner_pids_in(af: u32, class: i32, listener_local: SocketAddr, peer: SocketAddr) -> Option<Vec<u32>> {
        let table = tcp_table(af, class)?;
        let mut pids = Vec::new();
        if af == AF_INET {
            let off = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
            for r in rows::<MIB_TCPROW_OWNER_PID>(&table, off)? {
                let local = SocketAddr::new(IpAddr::V4(ipv4_from_dw(r.dwLocalAddr)), port_from_dw(r.dwLocalPort));
                let remote = SocketAddr::new(IpAddr::V4(ipv4_from_dw(r.dwRemoteAddr)), port_from_dw(r.dwRemotePort));
                if tcp_row_matches(local, remote, listener_local, peer) {
                    pids.push(r.dwOwningPid);
                }
            }
        } else {
            let off = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
            for r in rows::<MIB_TCP6ROW_OWNER_PID>(&table, off)? {
                let local = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)), port_from_dw(r.dwLocalPort));
                let remote = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)), port_from_dw(r.dwRemotePort));
                if tcp_row_matches(local, remote, listener_local, peer) {
                    pids.push(r.dwOwningPid);
                }
            }
        }
        Some(pids)
    }

    /// Find the owning PID(s) of the client side of an accepted loopback connection.
    pub(super) fn tcp_owner_pids(listener_local: SocketAddr, peer: SocketAddr) -> Vec<u32> {
        let peer_c = canonical_addr(peer);
        // Primary family first (IPv4 peers, incl. IPv4-mapped, live in the AF_INET table; a
        // dual-stack AF_INET6 client socket may still report a mapped address in the v6 table).
        let order: [u32; 2] = if peer_c.is_ipv4() { [AF_INET, AF_INET6] } else { [AF_INET6, AF_INET] };
        for af in order {
            for class in [TCP_TABLE_OWNER_PID_CONNECTIONS, TCP_TABLE_OWNER_PID_ALL] {
                match tcp_owner_pids_in(af, class, listener_local, peer) {
                    Some(p) if !p.is_empty() => return p,
                    Some(_) => break, // table read fine, just no row in this family
                    None => continue, // try the _ALL class as a fallback
                }
            }
        }
        Vec::new()
    }

    fn udp_owner_pids(src: SocketAddr) -> Vec<u32> {
        let mut pids = Vec::new();
        if let Some(table) = udp_table(AF_INET) {
            let off = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
            if let Some(rs) = rows::<MIB_UDPROW_OWNER_PID>(&table, off) {
                for r in rs {
                    let local = SocketAddr::new(IpAddr::V4(ipv4_from_dw(r.dwLocalAddr)), port_from_dw(r.dwLocalPort));
                    if udp_row_may_own(local, src) {
                        pids.push(r.dwOwningPid);
                    }
                }
            } else {
                return Vec::new();
            }
        } else {
            return Vec::new();
        }
        // A dual-stack `[::]:port` socket can also own an IPv4 source: the IPv6 table must be
        // readable too, otherwise ownership is ambiguous (fail closed).
        let Some(table) = udp_table(AF_INET6) else { return Vec::new() };
        let off = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
        let Some(rs) = rows::<MIB_UDP6ROW_OWNER_PID>(&table, off) else { return Vec::new() };
        for r in rs {
            let local = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)), port_from_dw(r.dwLocalPort));
            // Only exact IPv4-mapped / IPv6 binds or a dual-stack wildcard can own `src`.
            if udp_row_may_own(local, src) {
                pids.push(r.dwOwningPid);
            }
        }
        pids
    }

    /// Aligned buffer holding a `TOKEN_USER` (with its embedded SID) for some token.
    struct TokenUserBuf(Vec<u64>);

    // SAFETY: the buffer is plain memory owned by this struct; the embedded SID pointer only
    // points into the same heap allocation, which never moves or changes after construction.
    unsafe impl Send for TokenUserBuf {}
    unsafe impl Sync for TokenUserBuf {}

    impl TokenUserBuf {
        fn sid(&self) -> *mut c_void {
            // SAFETY: the buffer was filled by GetTokenInformation(TokenUser) and is large
            // enough for a TOKEN_USER header.
            unsafe { std::ptr::read_unaligned(self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
        }
    }

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn token_user_of_process(process: HANDLE) -> Option<TokenUserBuf> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: valid process handle; `token` receives a new handle we close via OwnedHandle.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 || token.is_null() {
            return None;
        }
        let token = OwnedHandle(token);
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 || needed > 64 * 1024 {
            return None;
        }
        let words = (needed as usize).div_ceil(8);
        let mut buf: Vec<u64> = vec![0; words];
        let mut ret: u32 = 0;
        // SAFETY: buffer has `words * 8 >= needed` bytes.
        let ok = unsafe {
            GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), (words * 8) as u32, &mut ret)
        };
        if ok == 0 || (ret as usize) < std::mem::size_of::<TOKEN_USER>() {
            return None;
        }
        let tu = TokenUserBuf(buf);
        if tu.sid().is_null() {
            return None;
        }
        Some(tu)
    }

    fn current_user() -> Option<&'static TokenUserBuf> {
        static CURRENT: OnceLock<Option<TokenUserBuf>> = OnceLock::new();
        CURRENT
            .get_or_init(|| {
                // SAFETY: GetCurrentProcess returns a pseudo-handle that must not be closed.
                token_user_of_process(unsafe { GetCurrentProcess() })
            })
            .as_ref()
    }

    /// Owner verdict of one PID: our user, another user (System / Idle, a token of another SID, or a
    /// process we may not open), or unknown (the process is gone / our own token is unreadable).
    pub(super) fn pid_owner(pid: u32) -> PeerOwner {
        // 0 = System Idle Process, 4 = System: never a browser.
        if pid == 0 || pid == 4 {
            return PeerOwner::OtherUser;
        }
        if pid == std::process::id() {
            return PeerOwner::SameUser;
        }
        let Some(me) = current_user() else { return PeerOwner::Unknown };
        // SAFETY: plain Win32 calls; handles are closed by OwnedHandle.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            // ERROR_INVALID_PARAMETER: no such process (it exited after its socket row was read).
            return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
                PeerOwner::Unknown
            } else {
                PeerOwner::OtherUser
            };
        }
        let h = OwnedHandle(h);
        let Some(other) = token_user_of_process(h.0) else { return PeerOwner::OtherUser };
        if unsafe { EqualSid(me.sid(), other.sid()) != 0 } {
            PeerOwner::SameUser
        } else {
            PeerOwner::OtherUser
        }
    }

    pub(super) fn pid_is_same_user(pid: u32) -> bool {
        pid_owner(pid) == PeerOwner::SameUser
    }

    fn all_same_user(pids: &[u32]) -> bool {
        !pids.is_empty() && pids.iter().all(|p| pid_is_same_user(*p))
    }

    pub(super) fn tcp_peer_is_same_user(listener_local: SocketAddr, peer: SocketAddr) -> bool {
        all_same_user(&tcp_owner_pids(listener_local, peer))
    }

    pub(super) fn udp_peer_is_same_user(src: SocketAddr) -> bool {
        all_same_user(&udp_owner_pids(src))
    }

    /// TCP owner rows `(local, remote, pid)` of one address family, indexed by local port. Same table
    /// choice as [`tcp_owner_pids`]: the `_CONNECTIONS` class, else `_ALL`; `None` when neither reads.
    type TcpRows = std::collections::HashMap<u16, Vec<(SocketAddr, SocketAddr, u32)>>;

    fn tcp_rows_by_local_port(af: u32) -> Option<TcpRows> {
        let table = tcp_table(af, TCP_TABLE_OWNER_PID_CONNECTIONS)
            .or_else(|| tcp_table(af, TCP_TABLE_OWNER_PID_ALL))?;
        let mut out: TcpRows = std::collections::HashMap::new();
        if af == AF_INET {
            let off = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
            for r in rows::<MIB_TCPROW_OWNER_PID>(&table, off)? {
                let local = SocketAddr::new(IpAddr::V4(ipv4_from_dw(r.dwLocalAddr)), port_from_dw(r.dwLocalPort));
                let remote = SocketAddr::new(IpAddr::V4(ipv4_from_dw(r.dwRemoteAddr)), port_from_dw(r.dwRemotePort));
                out.entry(local.port()).or_default().push((local, remote, r.dwOwningPid));
            }
        } else {
            let off = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
            for r in rows::<MIB_TCP6ROW_OWNER_PID>(&table, off)? {
                let local = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)), port_from_dw(r.dwLocalPort));
                let remote = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)), port_from_dw(r.dwRemotePort));
                out.entry(local.port()).or_default().push((local, remote, r.dwOwningPid));
            }
        }
        Some(out)
    }

    /// UDP owner rows `(local, pid)` of both families indexed by port; `None` unless BOTH tables read
    /// (a dual-stack `[::]` socket can own an IPv4 source, so a missing table is ambiguous).
    fn udp_rows_by_port() -> Option<std::collections::HashMap<u16, Vec<(SocketAddr, u32)>>> {
        let mut out: std::collections::HashMap<u16, Vec<(SocketAddr, u32)>> = std::collections::HashMap::new();
        let t4 = udp_table(AF_INET)?;
        let off4 = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
        for r in rows::<MIB_UDPROW_OWNER_PID>(&t4, off4)? {
            let local = SocketAddr::new(IpAddr::V4(ipv4_from_dw(r.dwLocalAddr)), port_from_dw(r.dwLocalPort));
            out.entry(local.port()).or_default().push((local, r.dwOwningPid));
        }
        let t6 = udp_table(AF_INET6)?;
        let off6 = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
        for r in rows::<MIB_UDP6ROW_OWNER_PID>(&t6, off6)? {
            let local = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)), port_from_dw(r.dwLocalPort));
            out.entry(local.port()).or_default().push((local, r.dwOwningPid));
        }
        Some(out)
    }

    /// Batched, tri-state form of [`tcp_peer_is_same_user`] / [`udp_peer_is_same_user`]: each owner
    /// table is read at most once per batch and each PID's token at most once.
    pub(super) fn batch_owners(queries: &[super::PeerQuery]) -> Vec<PeerOwner> {
        use super::PeerQuery;
        let mut v4: Option<Option<TcpRows>> = None;
        let mut v6: Option<Option<TcpRows>> = None;
        let mut udp: Option<Option<std::collections::HashMap<u16, Vec<(SocketAddr, u32)>>>> = None;
        let mut pid_verdicts: std::collections::HashMap<u32, PeerOwner> = std::collections::HashMap::new();
        let mut verdict_of = |pids: &[u32]| -> PeerOwner {
            PeerOwner::of_all(
                pids.iter()
                    .map(|p| *pid_verdicts.entry(*p).or_insert_with(|| pid_owner(*p)))
                    .collect::<Vec<_>>(),
            )
        };
        let mut out = Vec::with_capacity(queries.len());
        for q in queries {
            let ok = match *q {
                PeerQuery::Tcp { listener_local, peer } => {
                    let peer_c = canonical_addr(peer);
                    let order: [u32; 2] = if peer_c.is_ipv4() { [AF_INET, AF_INET6] } else { [AF_INET6, AF_INET] };
                    let mut pids: Vec<u32> = Vec::new();
                    for af in order {
                        let slot = if af == AF_INET { &mut v4 } else { &mut v6 };
                        let rows = slot.get_or_insert_with(|| tcp_rows_by_local_port(af));
                        let Some(rows) = rows.as_ref() else { continue };
                        if let Some(cands) = rows.get(&peer.port()) {
                            pids.extend(
                                cands
                                    .iter()
                                    .filter(|(l, r, _)| tcp_row_matches(*l, *r, listener_local, peer))
                                    .map(|(_, _, pid)| *pid),
                            );
                        }
                        if !pids.is_empty() {
                            break;
                        }
                    }
                    verdict_of(&pids)
                }
                PeerQuery::Udp { src } => {
                    let rows = udp.get_or_insert_with(udp_rows_by_port);
                    match rows.as_ref() {
                        None => PeerOwner::Unknown,
                        Some(rows) => {
                            let pids: Vec<u32> = rows
                                .get(&src.port())
                                .map(|c| c.iter().filter(|(l, _)| udp_row_may_own(*l, src)).map(|(_, p)| *p).collect())
                                .unwrap_or_default();
                            verdict_of(&pids)
                        }
                    }
                }
            };
            out.push(ok);
        }
        out
    }
}

#[cfg(test)]
mod peer_tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};
    use std::time::{Duration, Instant};

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn tcp_row_matching_rules() {
        let listener = sa("127.0.0.1:5000");
        let peer = sa("127.0.0.1:61000");
        // Client row: local = peer, remote = listener.
        assert!(tcp_row_matches(peer, listener, listener, peer));
        // Server-side accepted row (local = listener, remote = peer) must NOT match.
        assert!(!tcp_row_matches(listener, peer, listener, peer));
        // Wrong ports / IPs.
        assert!(!tcp_row_matches(sa("127.0.0.1:61001"), listener, listener, peer));
        assert!(!tcp_row_matches(peer, sa("127.0.0.1:5001"), listener, peer));
        assert!(!tcp_row_matches(peer, sa("127.0.0.2:5000"), listener, peer));
        // Unspecified listener IP matches on port only.
        assert!(tcp_row_matches(peer, sa("127.0.0.2:5000"), sa("0.0.0.0:5000"), peer));
        // IPv4-mapped IPv6 peers are normalized.
        let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 61000);
        assert!(tcp_row_matches(peer, listener, listener, mapped));
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 61000);
        assert!(tcp_row_matches(v6, sa("[::1]:5000"), sa("[::1]:5000"), v6));
    }

    #[test]
    fn udp_row_matching_rules() {
        let src = sa("127.0.0.1:40000");
        assert!(udp_row_may_own(sa("127.0.0.1:40000"), src));
        assert!(udp_row_may_own(sa("0.0.0.0:40000"), src));
        assert!(udp_row_may_own(sa("[::]:40000"), src));
        assert!(!udp_row_may_own(sa("127.0.0.1:40001"), src));
        assert!(!udp_row_may_own(sa("127.0.0.2:40000"), src));
    }

    #[test]
    fn loopback_connection_from_this_process_is_accepted_and_fast() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server_side, peer) = listener.accept().unwrap();
        let local = server_side.local_addr().unwrap();
        assert_eq!(peer, client.local_addr().unwrap());

        let t0 = Instant::now();
        let rounds = 20u32;
        for _ in 0..rounds {
            assert!(loopback_peer_is_same_user(local, peer));
        }
        let avg = t0.elapsed() / rounds;
        eprintln!("loopback_peer_is_same_user: {avg:?} per call");
        assert!(avg < Duration::from_millis(50), "peer lookup too slow: {avg:?} per call");

        #[cfg(windows)]
        {
            assert_eq!(imp::tcp_owner_pids(local, peer), vec![std::process::id()]);
        }
    }

    #[cfg(windows)]
    #[test]
    fn unknown_or_system_peers_fail_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        // No connection with this 4-tuple exists => no owner row => rejected.
        let bogus_peer = sa("127.0.0.1:1");
        assert!(!loopback_peer_is_same_user(local, bogus_peer));
        // System Idle / System PIDs are never accepted; our own PID always is.
        assert!(!imp::pid_is_same_user(0));
        assert!(!imp::pid_is_same_user(4));
        assert!(imp::pid_is_same_user(std::process::id()));
        // Unbound UDP source => no owner => rejected.
        assert!(!loopback_udp_peer_is_same_user(sa("127.0.0.1:1")));
    }

    #[cfg(windows)]
    #[test]
    fn child_process_of_same_user_is_accepted() {
        // A child process runs with our token: its connection/PID must be accepted through the
        // full OpenProcess + OpenProcessToken + EqualSid path (not the own-PID fast path).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let ps = format!(
            "$c = New-Object System.Net.Sockets.TcpClient('127.0.0.1', {port}); Start-Sleep -Seconds 4; $c.Close()"
        );
        let mut child = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn powershell");
        listener.set_nonblocking(false).unwrap();
        let (server_side, peer) = listener.accept().unwrap();
        let local = server_side.local_addr().unwrap();
        let pids = imp::tcp_owner_pids(local, peer);
        assert_eq!(pids, vec![child.id()], "owner row must point at the child process");
        assert!(imp::pid_is_same_user(child.id()));
        assert!(loopback_peer_is_same_user(local, peer));
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn udp_socket_of_this_process_is_accepted() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(loopback_udp_peer_is_same_user(s.local_addr().unwrap()));
        let w = UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = w.local_addr().unwrap().port();
        assert!(loopback_udp_peer_is_same_user(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port
        )));
    }
}

#[cfg(test)]
mod peer_batch_tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
    use std::time::{Duration, Instant};

    #[test]
    fn batch_matches_single_query_verdicts() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server_side, peer) = listener.accept().unwrap();
        let local = server_side.local_addr().unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let queries = vec![
            PeerQuery::Tcp { listener_local: local, peer },
            PeerQuery::Tcp { listener_local: local, peer: "127.0.0.1:1".parse().unwrap() },
            PeerQuery::Udp { src: udp.local_addr().unwrap() },
            PeerQuery::Udp { src: "127.0.0.1:1".parse().unwrap() },
            PeerQuery::Tcp { listener_local: local, peer },
        ];
        let got = peers_are_same_user(&queries);
        #[cfg(windows)]
        assert_eq!(got, vec![true, false, true, false, true]);
        #[cfg(not(windows))]
        assert_eq!(got, vec![true; 5]);
    }

    /// A connect flood is answered by the single checker thread in batches: hundreds of concurrent
    /// checks complete quickly and never need a tokio blocking-pool thread each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_checks_are_batched_and_fail_closed_for_unknown_peers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut keep = Vec::new();
        let mut pairs = Vec::new();
        for _ in 0..200 {
            let c = TcpStream::connect(addr).unwrap();
            let (s, peer) = listener.accept().unwrap();
            pairs.push((s.local_addr().unwrap(), peer));
            keep.push((c, s));
        }
        let t0 = Instant::now();
        let mut tasks = Vec::new();
        for (local, peer) in pairs.iter().copied() {
            tasks.push(tokio::spawn(loopback_peer_is_same_user_async(local, peer)));
            tasks.push(tokio::spawn(loopback_peer_is_same_user_async(
                local,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            )));
        }
        let mut ok = 0usize;
        let mut rejected = 0usize;
        for t in tasks {
            if t.await.unwrap() {
                ok += 1;
            } else {
                rejected += 1;
            }
        }
        let took = t0.elapsed();
        eprintln!("400 batched peer checks took {took:?}");
        assert_eq!(ok, 200);
        #[cfg(windows)]
        assert_eq!(rejected, 200);
        assert!(took < Duration::from_secs(20), "batched checks too slow: {took:?}");
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(loopback_udp_peer_is_same_user_async(s.local_addr().unwrap()).await);
    }

    #[test]
    fn combined_owner_verdict_fails_closed() {
        use PeerOwner::*;
        assert_eq!(PeerOwner::of_all([]), Unknown, "no owner row => not verifiable");
        assert_eq!(PeerOwner::of_all([SameUser, SameUser]), SameUser);
        assert_eq!(PeerOwner::of_all([SameUser, Unknown]), Unknown);
        assert_eq!(PeerOwner::of_all([Unknown, OtherUser, SameUser]), OtherUser);
        assert!(SameUser.is_same_user() && !OtherUser.is_same_user() && !Unknown.is_same_user());
    }

    /// A missing owner row (socket already closed, as at browser shutdown) is `Unknown`, not a foreign user.
    #[cfg(windows)]
    #[test]
    fn missing_owner_row_is_unknown_not_foreign() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server_side, peer) = listener.accept().unwrap();
        let local = server_side.local_addr().unwrap();
        let closed = UdpSocket::bind("127.0.0.1:0").unwrap();
        let closed_src = closed.local_addr().unwrap();
        drop(closed);
        let got = peer_owners(&[
            PeerQuery::Tcp { listener_local: local, peer },
            PeerQuery::Tcp { listener_local: local, peer: "127.0.0.1:1".parse().unwrap() },
            PeerQuery::Udp { src: closed_src },
        ]);
        assert_eq!(got, vec![PeerOwner::SameUser, PeerOwner::Unknown, PeerOwner::Unknown]);
        assert_eq!(imp::pid_owner(4), PeerOwner::OtherUser, "System is never our user");
        assert_eq!(imp::pid_owner(std::process::id()), PeerOwner::SameUser);
        drop(client);
    }

    /// O1: a saturated (or wedged) checker never turns into a refusal. A caller waits for a free slot
    /// (backpressure); when none frees up in time, or the checker never answers, it checks directly.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn saturated_checker_applies_backpressure_then_checks_directly() {
        use std::sync::atomic::Ordering;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server_side, peer) = listener.accept().unwrap();
        let own = PeerQuery::Tcp { listener_local: server_side.local_addr().unwrap(), peer };
        let bogus = PeerQuery::Tcp { listener_local: server_side.local_addr().unwrap(), peer: "127.0.0.1:1".parse().unwrap() };
        let expected_bogus = if cfg!(windows) { PeerOwner::Unknown } else { PeerOwner::SameUser };

        // (a) Backpressure: every slot is taken; a slot frees up while the caller waits -> batched answer.
        let (checker, rx) = PeerChecker::new(2, Duration::from_secs(5), Duration::from_secs(5));
        std::thread::spawn(move || PeerChecker::run_worker(rx));
        let checker = std::sync::Arc::new(checker);
        let held = checker.slots.clone().acquire_many_owned(2).await.unwrap();
        let direct_before = DIRECT_PEER_CHECKS.load(Ordering::Relaxed);
        let c = checker.clone();
        let waiting = tokio::spawn(async move { c.owner(own).await });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!waiting.is_finished(), "a saturated checker makes the caller wait, it does not refuse");
        drop(held);
        let t0 = Instant::now();
        assert_eq!(waiting.await.unwrap(), PeerOwner::SameUser);
        assert!(t0.elapsed() < Duration::from_secs(3));
        assert_eq!(DIRECT_PEER_CHECKS.load(Ordering::Relaxed), direct_before, "answered by the checker");

        // (b) Sustained saturation: no slot within the admission wait -> direct check (same verdicts).
        let (checker, rx) = PeerChecker::new(1, Duration::from_millis(200), Duration::from_secs(5));
        std::thread::spawn(move || PeerChecker::run_worker(rx));
        let _held = checker.slots.clone().acquire_owned().await.unwrap();
        let t0 = Instant::now();
        assert_eq!(checker.owner(own).await, PeerOwner::SameUser, "never rejected because of saturation");
        assert_eq!(checker.owner(bogus).await, expected_bogus);
        assert!(t0.elapsed() >= Duration::from_millis(400));
        assert!(DIRECT_PEER_CHECKS.load(Ordering::Relaxed) >= direct_before + 2);

        // (c) Wedged checker (queued, never answered): bounded reply wait, then a direct check.
        let (checker, rx) = PeerChecker::new(4, Duration::from_secs(1), Duration::from_millis(200));
        let t0 = Instant::now();
        assert_eq!(checker.owner(own).await, PeerOwner::SameUser);
        assert!(t0.elapsed() >= Duration::from_millis(200));
        drop(rx);
        // A checker whose thread is gone answers directly at once.
        assert_eq!(checker.owner(own).await, PeerOwner::SameUser);
    }
}
