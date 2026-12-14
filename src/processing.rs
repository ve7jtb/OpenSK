// Copyright 2023 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Processing keepalives for synchronous FN-DSA operations.

use opensk::ctap::KEEPALIVE_DELAY_MS;
use opensk::ctap::hid::{ChannelID, CtapHid, KeepaliveStatus};
use wasefire::sync::Mutex;
use wasefire::usb::ctap;

use crate::env::WasefireEnv;

// Only the main HID loop dispatches requests. Continuation packets carry
// the same CID as the initial packet. Never keep a CID across requests.
static ACTIVE: Mutex<Option<(ChannelID, u64)>> = Mutex::new(None);

pub fn begin(packet: &[u8; 64]) {
    *ACTIVE.lock() = Some((packet[..4].try_into().unwrap(), 0));
}

pub fn end() {
    *ACTIVE.lock() = None;
}

pub fn poll() {
    let mut active = ACTIVE.lock();
    let Some((cid, deadline)) = active.as_mut() else {
        return;
    };
    let Ok(now) = wasefire::clock::uptime_us() else {
        return;
    };
    if now < *deadline {
        return;
    }
    // Never wait on a busy endpoint inside crypto. Retry at the next
    // checkpoint. A keepalive always fits in one 64-byte report.
    let mut reports = CtapHid::<WasefireEnv>::keepalive(*cid, KeepaliveStatus::Processing);
    if matches!(ctap::write(&reports.next().unwrap()), Ok(true)) {
        // Leave time for endpoint polling and command transitions.
        *deadline = now + KEEPALIVE_DELAY_MS as u64 * 500;
    }
}
