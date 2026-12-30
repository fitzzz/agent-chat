//! Shared fixtures: real `Opened` values produced through `agentchat-crypto`.
#![allow(dead_code, reason = "each integration test binary uses a subset")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

use core::convert::Infallible;
use std::collections::BTreeSet;

use agentchat_crypto::rand_core::{TryCryptoRng, TryRng};
use agentchat_crypto::{DeviceKeys, DeviceSecret, Opened, open_envelope, seal_envelope};
use agentchat_policy::{ActGrant, GrantSnapshot, InboundContext, InboundVerdict, Limits, Route};
use agentchat_protocol::{
    AnsweredBy, AnsweringMode, BodyKind, CipherSuite, ContentRef, DeviceAddr, DeviceId,
    EnvelopeBody, EnvelopeHeader, EnvelopeId, GrantId, Intent, KemKeyId, ParticipantId, Provenance,
    Reply, RepoPolicy, Request, SealedEnvelope, SharedSessionId, TaskId, ThreadId, Timestamp,
};

#[derive(Debug, Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn below(&mut self, n: usize) -> usize {
        (self.try_next_u64().unwrap() % (n.max(1) as u64)) as usize
    }
    pub fn coin(&mut self) -> bool {
        self.below(2) == 0
    }
}

impl TryRng for Rng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok((self.try_next_u64()? >> 32) as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        Ok(x.wrapping_mul(0x2545_F491_4F6C_DD1D))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}
impl TryCryptoRng for Rng {}

pub const NOW: Timestamp = Timestamp(1_765_238_400_000);

pub struct Device {
    pub seed: u8,
    pub addr: DeviceAddr,
    pub keys: DeviceKeys,
}

pub fn device(seed: u8) -> Device {
    let mut rng = Rng(u64::from(seed) * 7919 + 1);
    let keys = DeviceKeys::from_secret(
        &DeviceSecret::from_bytes([seed; 32]),
        KemKeyId::from_timestamp_and_random(NOW.0, [seed; 10]),
        NOW.saturating_add_secs(agentchat_crypto::KEM_ROTATION_S),
        &mut rng,
    );
    Device {
        seed,
        addr: DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(
                NOW.0,
                [seed, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
            device: DeviceId::from_timestamp_and_random(NOW.0, [seed, 2, 0, 0, 0, 0, 0, 0, 0, 0]),
        },
        keys,
    }
}

pub fn grant_id() -> GrantId {
    GrantId::from_timestamp_and_random(NOW.0, [0xAB; 10])
}

pub fn session() -> SharedSessionId {
    SharedSessionId::from_timestamp_and_random(NOW.0, [0x55; 10])
}

pub fn ticket() -> TaskId {
    TaskId::from_timestamp_and_random(NOW.0, [0x33; 10])
}

pub fn body(kind: BodyKind) -> EnvelopeBody {
    EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(NOW.0, [0x22; 10]),
        task: ticket(),
        seq: 1,
        hops: 0,
        target: Some(session()),
        binding_generation: 1,
        kind,
    }
}

pub fn request(intent: Intent, text: &str) -> EnvelopeBody {
    body(BodyKind::Request(Request {
        intent,
        text: text.to_string(),
        refs: Vec::new(),
        turn_budget: None,
        room: None,
        attachments: Vec::new(),
    }))
}

pub fn request_with_refs(intent: Intent, text: &str, refs: Vec<ContentRef>) -> EnvelopeBody {
    body(BodyKind::Request(Request {
        intent,
        text: text.to_string(),
        refs,
        turn_budget: None,
        room: None,
        attachments: Vec::new(),
    }))
}

pub fn reply(text: &str) -> EnvelopeBody {
    body(BodyKind::Reply(Reply {
        text: text.to_string(),
        refs: Vec::new(),
        provenance: Provenance {
            answered_by: AnsweredBy::SharedContext,
            mode: Some(AnsweringMode::SharedContextOnly),
            as_of: NOW,
            needs_owner: false,
            redactions: 0,
            binding_generation: 1,
            sources: Vec::new(),
        },
        author: None,
        attachments: Vec::new(),
    }))
}

/// Bob (peer, seed 2) -> Fitz (owner, seed 1).
pub struct World {
    pub fitz: Device,
    pub bob: Device,
}

impl World {
    pub fn new() -> Self {
        Self {
            fitz: device(1),
            bob: device(2),
        }
    }

    pub fn header(&self, sent_at: Timestamp, ttl_s: u32) -> EnvelopeHeader {
        EnvelopeHeader {
            v: 1,
            id: EnvelopeId::from_timestamp_and_random(sent_at.0, [0x44; 10]),
            from: self.bob.addr.clone(),
            to: self.fitz.addr.clone(),
            to_kem_key: self.fitz.keys.public_keys().kem_key_id,
            grant: grant_id(),
            sent_at,
            ttl_s,
            suite: CipherSuite::X25519ChaCha20,
        }
    }

    /// Seals `plaintext` with the production `seal_envelope` and opens it as Fitz.
    pub fn open_bytes(&self, header: &EnvelopeHeader, plaintext: &[u8]) -> Opened {
        let mut rng = Rng(42);
        let sealed = seal_envelope(
            header,
            plaintext,
            &self.bob.keys,
            &self.fitz.keys.public_keys(),
            &mut rng,
        )
        .unwrap();
        self.open_sealed(&sealed)
    }

    pub fn open_sealed(&self, sealed: &SealedEnvelope) -> Opened {
        open_envelope(
            sealed,
            &self.bob.addr,
            &self.bob.keys.public_keys(),
            &self.fitz.addr,
            &self.fitz.keys,
        )
        .unwrap()
    }

    pub fn open(&self, b: &EnvelopeBody) -> Opened {
        self.open_bytes(&self.header(NOW, 3_600), &serde_json::to_vec(b).unwrap())
    }
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

/// Owned context; `.ctx()` borrows it as an `InboundContext`.
#[derive(Clone)]
pub struct Ctx {
    pub now: Timestamp,
    pub limits: Limits,
    pub already_seen: bool,
    pub sender_pinned: bool,
    pub grant: Option<GrantSnapshot>,
    pub matching_open_ticket: bool,
    pub owner_paused: bool,
    pub window_requests: u32,
    pub budget_exceeded: bool,
    pub thread_auto_turns: u32,
    pub identical_repeat_count: u32,
    pub repo_policy: Option<RepoPolicy>,
    pub live_confinement_active: bool,
    pub host_delegated: bool,
    pub act_grant: Option<ActGrant>,
}

impl Ctx {
    /// A happy-path context: Bob holds an active `SharedContextOnly` grant for Ask+Inform.
    pub fn new(world: &World) -> Self {
        Self {
            now: NOW,
            limits: Limits::default(),
            already_seen: false,
            sender_pinned: true,
            grant: Some(GrantSnapshot {
                id: grant_id(),
                session: session(),
                grantee_devices: vec![world.bob.addr.clone()],
                intents: BTreeSet::from([Intent::Ask, Intent::Inform]),
                mode: AnsweringMode::SharedContextOnly,
                expires_at: Some(NOW.saturating_add_secs(86_400)),
                revoked: false,
                muted: false,
                action_policy: None,
            }),
            matching_open_ticket: false,
            owner_paused: false,
            window_requests: 0,
            budget_exceeded: false,
            thread_auto_turns: 0,
            identical_repeat_count: 0,
            repo_policy: None,
            live_confinement_active: false,
            host_delegated: false,
            act_grant: None,
        }
    }

    pub fn ctx(&self) -> InboundContext<'_> {
        InboundContext {
            now: self.now,
            limits: &self.limits,
            already_seen: self.already_seen,
            sender_pinned: self.sender_pinned,
            grant: self.grant.as_ref(),
            matching_open_ticket: self.matching_open_ticket,
            owner_paused: self.owner_paused,
            window_requests: self.window_requests,
            budget_exceeded: self.budget_exceeded,
            thread_auto_turns: self.thread_auto_turns,
            identical_repeat_count: self.identical_repeat_count,
            repo_policy: self.repo_policy.as_ref(),
            live_confinement_active: self.live_confinement_active,
            host_delegated: self.host_delegated,
            act_grant: self.act_grant,
        }
    }

    pub fn grant_mut(&mut self) -> &mut GrantSnapshot {
        self.grant.as_mut().unwrap()
    }
}

/// Compact verdict label used by tests and the adversarial corpus.
pub fn label(v: &InboundVerdict) -> String {
    match v {
        InboundVerdict::Deliver(d) => match d.get().route {
            Route::AutoAnswer(AnsweringMode::AskMeFirst) => {
                "deliver:auto_answer:ask_me_first".into()
            }
            Route::AutoAnswer(AnsweringMode::SharedContextOnly) => {
                "deliver:auto_answer:shared_context_only".into()
            }
            Route::AutoAnswer(AnsweringMode::ReadOnlySideHelper) => {
                "deliver:auto_answer:read_only_side_helper".into()
            }
            Route::AutoAnswer(AnsweringMode::LiveReadOnly) => {
                "deliver:auto_answer:live_read_only".into()
            }
            Route::AutoLiveReadOnly => "deliver:auto_live_read_only".into(),
            Route::AutoLiveAct => "deliver:auto_live_act".into(),
            Route::NoteNoWake => "deliver:note_no_wake".into(),
            Route::LiveSession => "deliver:live_session".into(),
            Route::ReplyToAsker => "deliver:reply_to_asker".into(),
        },
        InboundVerdict::Hold(h) => format!(
            "hold:{}",
            serde_json::to_value(h.get().reason)
                .unwrap()
                .as_str()
                .unwrap()
        ),
        InboundVerdict::Reject { code, .. } => format!(
            "reject:{}",
            serde_json::to_value(code).unwrap().as_str().unwrap()
        ),
        InboundVerdict::Drop { .. } => "drop".into(),
    }
}
