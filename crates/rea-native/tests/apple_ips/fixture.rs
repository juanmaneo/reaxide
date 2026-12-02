//! Compact ReportCrash-shaped .ips input shared by capability integration tests.

/// A crash report with one ARM64 thread, a register, one frame, and one image.
pub const fn apple_ips_fixture() -> &'static [u8] {
    br#"{"bug_type":"309","timestamp":"2026-01-01 00:00:00.000 +0000","os_version":"macOS 15.0 (24A335)","bundleID":"test.reaxide.fixture","incident_id":"AAAA-BBBB","name":"rea-crash-fixture","platform":1}
{
  "procName":"rea-crash-fixture",
  "procPath":"/tmp/rea-crash-fixture",
  "pid":4242,
  "parentPid":100,
  "parentProc":"zsh",
  "cpuType":"ARM-64",
  "translated":false,
  "faultingThread":0,
  "osVersion":{"train":"macOS 15.0","build":"24A335","releaseType":"User"},
  "exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV","subtype":"KERN_INVALID_ADDRESS at 0x10","codes":"0x1, 0x10"},
  "termination":{"flags":0,"code":11,"namespace":"SIGNAL","indicator":"Segmentation fault: 11","byPid":4242,"byProc":"rea-crash-fixture"},
  "threads":[{"triggered":true,"id":1,"threadState":{"flavor":"ARM_THREAD_STATE64","x":[{"value":9594637537912899908}],"pc":{"value":4294968120}},"frames":[{"imageOffset":824,"symbol":"rea_fixture_fault","symbolLocation":12,"imageIndex":0}]}],
  "usedImages":[{"source":"P","arch":"arm64","base":4294967296,"size":16384,"uuid":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","path":"/tmp/rea-crash-fixture","name":"rea-crash-fixture"}]
}"#
}
