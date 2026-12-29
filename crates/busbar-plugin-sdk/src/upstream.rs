// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Normalized upstream status classes and failure dispositions.

macro_rules! dispositions {
    ($($(#[$doc:meta])* $name:ident => $label:literal,)*) => {
        /// Routing disposition for a classified upstream failure.
        /// Exhaustive by design so new variants force updates at every reader.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Disposition {
            $($(#[$doc])* $name,)*
        }

        impl Disposition {
            pub const ALL: &'static [Disposition] = &[$(Disposition::$name,)*];

            /// Metric label for this disposition (stable dashboard dimension).
            #[must_use]
            pub const fn label(self) -> &'static str {
                match self {
                    $(Disposition::$name => $label,)*
                }
            }
        }
    };
}

dispositions! {
    /// Caller's bad input; destination is not penalized and response is relayed.
    ClientFault => "client_fault",
    /// Transient upstream failure; triggers cooldown/error count and failover.
    TransientUpstream => "transient_upstream",
    /// Definitive destination failure (e.g. rejected key or exhausted account).
    HardDown => "hard_down",
    /// Request exceeds destination's context window; fail over without penalizing destination.
    ContextLength => "context_length",
}

macro_rules! status_classes {
    ($($(#[$doc:meta])* $name:ident => $token:literal, $disposition:ident,)*) => {
        /// Vendor-neutral classification of an upstream error response.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum StatusClass {
            $($(#[$doc])* $name,)*
        }

        impl StatusClass {
            pub const ALL: &'static [StatusClass] = &[$(StatusClass::$name,)*];

            /// Config token spelling of this class.
            #[must_use]
            pub const fn token(self) -> &'static str {
                match self {
                    $(StatusClass::$name => $token,)*
                }
            }

            /// Parse a config token into a `StatusClass`.
            #[must_use]
            pub fn parse(token: &str) -> Option<StatusClass> {
                match token {
                    $($token => Some(StatusClass::$name),)*
                    _ => None,
                }
            }

            /// Disposition implied by this status class.
            #[must_use]
            pub const fn disposition(self) -> Disposition {
                match self {
                    $(StatusClass::$name => Disposition::$disposition,)*
                }
            }
        }
    };
}

status_classes! {
    /// Rate limit / throttle (transient; may recover after upstream backoff).
    RateLimit => "rate_limit", TransientUpstream,
    /// Overloaded server (transient).
    Overloaded => "overloaded", TransientUpstream,
    /// Server error 5xx (transient).
    ServerError => "server_error", TransientUpstream,
    /// Request timeout (transient).
    Timeout => "timeout", TransientUpstream,
    /// Network failure (transient).
    Network => "network", TransientUpstream,
    /// Authentication failure 401/403 (destination key rejected).
    Auth => "auth", HardDown,
    /// Billing / insufficient balance (destination account exhausted).
    Billing => "billing", HardDown,
    /// Client error 4xx other than 401/403 (caller fault; destination not penalized).
    ClientError => "client_error", ClientFault,
    /// Request exceeds destination window (destination healthy; fail over without penalty).
    ContextLength => "context_length", ContextLength,
}
