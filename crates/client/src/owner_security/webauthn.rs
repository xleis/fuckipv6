use anyhow::Result;
use webauthn_rs::prelude::Url;
const LOCAL_RP_ID: &str = "localhost";

pub(crate) struct OwnerWebauthn {
    rp_id: String,
    origin: String,
}

impl OwnerWebauthn {
    pub(crate) fn new(port: u16) -> Result<Self> {
        if port == 0 {
            anyhow::bail!("WebAuthn 需要已绑定的本地 WebUI 端口");
        }
        let origin = format!("http://{LOCAL_RP_ID}:{port}");
        Ok(Self {
            rp_id: LOCAL_RP_ID.to_string(),
            origin,
        })
    }

    pub(crate) fn public(origin: &Url) -> Result<Self> {
        if origin.scheme() != "https" {
            anyhow::bail!("公网 WebAuthn origin 必须使用 https");
        }
        let host = origin
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("公网 WebAuthn origin 缺少主机名"))?;
        if host.eq_ignore_ascii_case(LOCAL_RP_ID) {
            anyhow::bail!("公网 WebAuthn 不能使用 localhost 作为 RP ID");
        }
        let origin = origin.origin().ascii_serialization();
        Ok(Self {
            rp_id: host.to_string(),
            origin,
        })
    }

    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    pub(crate) fn rp_id(&self) -> &str {
        &self.rp_id
    }
}
