pub mod protocol;
pub mod signer;

pub use protocol::{
    AgentMessage, AgentResponse, MAX_AGENT_MESSAGE_LEN, SSH_AGENT_FAILURE,
    SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE, SSH_AGENT_SUCCESS,
    SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST, read_frame, serve_connection,
    write_frame,
};
pub use signer::{SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512, SignError, sign_with_entry};
