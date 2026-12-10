// Copyright Istio Authors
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

use std::io::{Error, ErrorKind};
use std::time::Duration;

pub const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

pub fn is_runtime_shutdown(e: &Error) -> bool {
    if e.kind() == ErrorKind::Other
        && e.to_string() == "A Tokio 1.x context was found, but it is being shutdown."
    {
        return true;
    }
    false
}

pub fn is_connection_error(e: &Error) -> bool {
    use ErrorKind::*;
    matches!(
        e.kind(),
        ConnectionAborted | ConnectionReset | ConnectionRefused
    )
}

/// Pause after a failed accept so persistent errors (e.g. EMFILE) don't spin the loop.
pub async fn accept_error_backoff(e: &Error) {
    if !is_connection_error(e) {
        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
    }
}
