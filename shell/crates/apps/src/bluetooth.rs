//! What bluetoothapis.dll's `ShzBluetoothSnapshot` and `ShzBluetoothControl` take and give:
//! the layout of shizukudos/win64/include/shzbt.h.

pub const DEVICES: usize = 32;
pub const NAME: usize = 64;

pub const OP_POWER: u32 = 1;
pub const OP_SCAN: u32 = 2;
pub const OP_DISCOVERABLE: u32 = 3;
pub const OP_PAIR: u32 = 4;
pub const OP_CONNECT: u32 = 5;
pub const OP_DISCONNECT: u32 = 6;
pub const OP_FORGET: u32 = 7;
pub const OP_ANSWER: u32 = 8;

pub const PAIRED: u32 = 0x0001;
pub const CONNECTED: u32 = 0x0002;
pub const BUSY: u32 = 0x0004;
pub const FOUND: u32 = 0x0008;
pub const INPUT: u32 = 0x0010;
pub const AUDIO: u32 = 0x0020;
pub const KEYBOARD: u32 = 0x0080;
pub const POINTER: u32 = 0x0100;
pub const GAMEPAD: u32 = 0x0200;

pub const STATE_STARTING: u32 = 1;
pub const STATE_ON: u32 = 2;
pub const STATE_FAILED: u32 = 3;

pub const PROMPT_CONFIRM_NUMBER: u32 = 1;
pub const PROMPT_SHOW_PASSKEY: u32 = 2;
pub const PROMPT_ENTER_PASSKEY: u32 = 3;
pub const PROMPT_CONFIRM_PAIR: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
pub struct Device {
    pub address: [u8; 6],
    pub address_type: u8,
    pub rssi: i8,
    pub flags: u32,
    pub class_of_device: u32,
    pub appearance: u16,
    pub last_error: i16,
    pub name: [u8; NAME],
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
pub struct Snapshot {
    pub size: u32,
    pub protocol: u32,
    pub status: i32,
    pub present: u32,
    pub enabled: u32,
    pub state: u32,
    pub address: [u8; 6],
    pub scanning: u8,
    pub discoverable: u8,
    pub manufacturer: u16,
    pub hci_version: u8,
    pub low_energy: u8,
    pub keys_persist: u32,
    pub prompt: u32,
    pub prompt_number: u32,
    pub prompt_serial: u32,
    pub prompt_address: [u8; 6],
    pub reserved: [u8; 2],
    pub name: [u8; NAME],
    pub count: u32,
    pub device: [Device; DEVICES],
}

// bluetoothapis.c asserts the same sizes.
const _: () = assert!(size_of::<Device>() == 84 && size_of::<Snapshot>() == 2816);
const _: () = assert!(std::mem::offset_of!(Snapshot, keys_persist) == 36);
const _: () = assert!(std::mem::offset_of!(Snapshot, count) == 124);

impl Default for Device {
    fn default() -> Self {
        Self {
            address: [0; 6],
            address_type: 0,
            rssi: 0,
            flags: 0,
            class_of_device: 0,
            appearance: 0,
            last_error: 0,
            name: [0; NAME],
        }
    }
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            size: 0,
            protocol: 0,
            status: 0,
            present: 0,
            enabled: 0,
            state: 0,
            address: [0; 6],
            scanning: 0,
            discoverable: 0,
            manufacturer: 0,
            hci_version: 0,
            low_energy: 0,
            keys_persist: 0,
            prompt: 0,
            prompt_number: 0,
            prompt_serial: 0,
            prompt_address: [0; 6],
            reserved: [0; 2],
            name: [0; NAME],
            count: 0,
            device: [Device::default(); DEVICES],
        }
    }
}

impl Snapshot {
    pub fn devices(&self) -> &[Device] {
        &self.device[..(self.count as usize).min(DEVICES)]
    }

    pub fn find(&self, address: [u8; 6]) -> Option<&Device> {
        self.devices().iter().find(|d| d.address == address)
    }
}

/// One `ShzBluetoothControl` call.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Command {
    pub op: u32,
    pub address: [u8; 6],
    pub address_type: u8,
    pub arg: u32,
    pub serial: u32,
    pub passkey: u32,
}

/// A zero-terminated UTF-8 name field.
pub fn text(field: &[u8]) -> String {
    let n = field.iter().position(|&c| c == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..n]).trim().to_string()
}
