//! Per-version packet ids. Only packets the proxy itself reads or writes are listed.
//!
//! To add a Minecraft version, run the vanilla server's data generator
//! (`java -DbundlerMainClass=net.minecraft.data.Main -jar server.jar --reports`)
//! and copy the ids from `generated/reports/packets.json`.

#[derive(Debug, Clone, Copy)]
pub struct Proto {
    pub version: i32,
    pub name: &'static str,
    // play, server -> client
    pub commands: i32,
    pub disconnect: i32,
    pub start_config: i32,
    pub system_chat: i32,
    // play, client -> server
    pub chat_ack: i32,
    pub chat_command: i32,
    pub client_info: i32,
    pub config_ack: i32,
    // play, custom payload (plugin message) to the client / to the server
    pub payload_c: i32,
    pub payload_s: i32,
}

/// play, server -> client; the same in every supported version.
pub const BUNDLE_DELIMITER: i32 = 0;
/// configuration, client -> server; the same in every supported version.
pub const CFG_CLIENT_INFO: i32 = 0;

impl Proto {
    // Cookies shifted the configuration ids by one in 1.20.5.
    pub fn cfg_custom_payload_s(&self) -> i32 {
        if self.version >= 766 { 2 } else { 1 }
    }
    pub fn cfg_disconnect(&self) -> i32 {
        if self.version >= 766 { 2 } else { 1 }
    }
    /// Same id in both directions.
    pub fn cfg_finish(&self) -> i32 {
        if self.version >= 766 { 3 } else { 2 }
    }
    /// play, server -> client
    pub fn suggestions(&self) -> i32 {
        self.commands - 1
    }
    /// play, client -> server
    pub fn tab_complete(&self) -> i32 {
        self.client_info + 1
    }
    /// play, client -> server; separate from plain commands since 1.20.5.
    pub fn signed_command(&self) -> Option<i32> {
        (self.version >= 766).then_some(self.chat_command + 1)
    }
    /// End of a command argument node: the argument is the rest of the line,
    /// and completions are requested from the server.
    pub fn free_text(&self) -> &'static [u8] {
        if self.version >= 779 { &[20, 0] } else { b"\x05\x02\x14minecraft:ask_server" }
    }
    /// Login success carries the server session id.
    pub fn session_id(&self) -> bool {
        self.version >= 776
    }
    /// X25519 key exchange and explicit "options" handshake instead of RSA.
    pub fn x25519_login(&self) -> bool {
        self.version >= 779
    }
}

#[rustfmt::skip]
const fn p(version: i32, name: &'static str, c: [i32; 4], s: [i32; 4], payload: [i32; 2]) -> Proto {
    Proto {
        version, name,
        commands: c[0], disconnect: c[1], start_config: c[2], system_chat: c[3],
        chat_ack: s[0], chat_command: s[1], client_info: s[2], config_ack: s[3],
        payload_c: payload[0], payload_s: payload[1],
    }
}

#[rustfmt::skip]
pub const ALL: &[Proto] = &[
    p(764, "1.20.2",        [0x11, 0x1b, 0x65, 0x67], [3, 4, 0x09, 0x0b], [0x18, 0xf]),
    p(765, "1.20.3-1.20.4", [0x11, 0x1b, 0x67, 0x69], [3, 4, 0x09, 0x0b], [0x18, 0x10]),
    p(766, "1.20.5-1.20.6", [0x11, 0x1d, 0x69, 0x6c], [3, 4, 0x0a, 0x0c], [0x19, 0x12]),
    p(767, "1.21-1.21.1",   [0x11, 0x1d, 0x69, 0x6c], [3, 4, 0x0a, 0x0c], [0x19, 0x12]),
    p(768, "1.21.2-1.21.3", [0x11, 0x1d, 0x70, 0x73], [4, 5, 0x0c, 0x0e], [0x19, 0x14]),
    p(769, "1.21.4",        [0x11, 0x1d, 0x70, 0x73], [4, 5, 0x0c, 0x0e], [0x19, 0x14]),
    p(770, "1.21.5",        [0x10, 0x1c, 0x6f, 0x72], [4, 5, 0x0c, 0x0e], [0x18, 0x14]),
    p(771, "1.21.6",        [0x10, 0x1c, 0x6f, 0x72], [5, 6, 0x0d, 0x0f], [0x18, 0x15]),
    p(772, "1.21.7-1.21.8", [0x10, 0x1c, 0x6f, 0x72], [5, 6, 0x0d, 0x0f], [0x18, 0x15]),
    p(773, "1.21.9-1.21.10",[0x10, 0x20, 0x74, 0x77], [5, 6, 0x0d, 0x0f], [0x18, 0x15]),
    p(774, "1.21.11",       [0x10, 0x20, 0x74, 0x77], [5, 6, 0x0d, 0x0f], [0x18, 0x15]),
    p(775, "26.1",          [0x10, 0x20, 0x76, 0x79], [6, 7, 0x0e, 0x10], [0x18, 0x16]),
    p(776, "26.2",          [0x10, 0x20, 0x76, 0x79], [6, 7, 0x0e, 0x10], [0x18, 0x16]),
    p(777, "26.3",          [0x10, 0x20, 0x78, 0x7c], [6, 7, 0x0e, 0x10], [0x18, 0x16]),
    p(779, "26.4.1",        [0x11, 0x21, 0x79, 0x7d], [6, 7, 0x0e, 0x10], [0x19, 0x16]),
];

pub const LATEST: i32 = ALL[ALL.len() - 1].version;
pub const RANGE: &str = "1.20.2 - 26.3, 26.4.1";

pub fn find(version: i32) -> Option<&'static Proto> {
    ALL.iter().find(|p| p.version == version)
}
