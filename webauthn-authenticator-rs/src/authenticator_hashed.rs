//! Specialized alternative traits for authenticator backends.
#[cfg(feature = "ctap2")]
use std::collections::BTreeMap;

#[cfg(feature = "ctap2")]
use serde_cbor_2::{ser::to_vec_packed, Value};
use url::Url;
#[cfg(feature = "ctap2")]
use webauthn_rs_proto::PublicKeyCredentialDescriptor;
use webauthn_rs_proto::{
    PublicKeyCredential, PublicKeyCredentialCreationOptions, PublicKeyCredentialRequestOptions,
    RegisterPublicKeyCredential,
};

#[cfg(any(all(doc, not(doctest)), feature = "ctap2"))]
use crate::ctap2::commands::{
    valid_assertion_user_handle, AssertionWithUser, GetAssertionRequest, GetAssertionResponse,
    MakeCredentialRequest, MakeCredentialResponse,
};
#[cfg(any(all(doc, not(doctest)), feature = "ctap2", feature = "win10"))]
use crate::util::{creation_to_clientdata, get_to_clientdata};
use crate::{crypto::compute_sha256, error::WebauthnCError, AuthenticatorBackend};

/// [AuthenticatorBackend] with a `client_data_hash` parameter, for proxying
/// requests.
///
/// **Note:** unless you're proxying autentication requests, use the
/// [AuthenticatorBackend] trait instead. There is an implementation of
/// [AuthenticatorBackend] for `T: AuthenticatorBackendHashedClientData`.
///
/// Normally, [AuthenticatorBackend] takes the `origin` and `options.challenge`
/// parameters, serialises it to JSON, and then hashes it to produce
/// `client_data_hash`, which the authenticator signs. That JSON and the
/// signature are returned to the relying party, which it can check contain
/// expected values and are signed correctly.
///
/// This doesn't work when proxying an authenticator, where an initiator (web
/// browser) has *already* produced a `client_data_hash` for the authenticator
/// to sign, and changing it will cause the authenticator to sign something else
/// (and fail verification).
///
/// This trait instead takes a `client_data_hash` directly, and ignores the
/// `options.challenge` parameter. The downside is that this *can't* return a
/// `client_data_json` (the value is unknown), because the authenticator
/// wouldn't normally get a `client_data_json`.
///
/// This is similar to
/// [`BrowserPublicKeyCredentialCreationOptions.Builder.setClientDataHash()`][0]
/// on Android (Google Play Services FIDO API), which Chromium uses to proxy
/// caBLE requests (which only contain `client_data_json`) to an authenticator
/// stored in the device's secure element.
///
/// [AuthenticatorBackendHashedClientData] provides a [AuthenticatorBackend]
/// implementation – so backends should only implement **one** of those APIs,
/// preferring to implement [AuthenticatorBackendHashedClientData] if possible.
///
/// This interface won't be feasiable to implement on all platforms. For
/// example, Windows' Webauthn API takes a `client_data_json` and always hashes
/// it, and Apple's Passkey API takes `relyingPartyIdentifier` (origin) and
/// `challenge` parameters and generates the `client_data_json` for you.
///
/// Most clients should prefer to use the [AuthenticatorBackend] trait.
///
/// **See also:** [perform_register_with_request], [perform_auth_with_request]
///
/// [0]: https://developers.google.com/android/reference/com/google/android/gms/fido/fido2/api/common/BrowserPublicKeyCredentialCreationOptions.Builder#public-browserpublickeycredentialcreationoptions.builder-setclientdatahash-byte[]-clientdatahash
pub trait AuthenticatorBackendHashedClientData {
    fn perform_register(
        &mut self,
        client_data_hash: Vec<u8>,
        options: PublicKeyCredentialCreationOptions,
        timeout_ms: u32,
    ) -> Result<RegisterPublicKeyCredential, WebauthnCError>;

    fn perform_auth(
        &mut self,
        client_data_hash: Vec<u8>,
        options: PublicKeyCredentialRequestOptions,
        timeout_ms: u32,
    ) -> Result<PublicKeyCredential, WebauthnCError>;
}

/// This provides a [AuthenticatorBackend] implementation for
/// [AuthenticatorBackendHashedClientData] implementations.
///
/// This implementation creates and hashes the `client_data_json`, and inserts
/// it back into the response type as normal.
#[cfg(any(all(doc, not(doctest)), feature = "ctap2", feature = "win10"))]
impl<T: AuthenticatorBackendHashedClientData> AuthenticatorBackend for T {
    fn perform_register(
        &mut self,
        origin: Url,
        options: PublicKeyCredentialCreationOptions,
        timeout_ms: u32,
    ) -> Result<RegisterPublicKeyCredential, WebauthnCError> {
        let client_data = creation_to_clientdata(origin, options.challenge.clone());
        let client_data: Vec<u8> = serde_json::to_string(&client_data)
            .map_err(|_| WebauthnCError::Json)?
            .into();
        let client_data_hash = compute_sha256(&client_data).to_vec();
        let mut cred = self.perform_register(client_data_hash, options, timeout_ms)?;
        cred.response.client_data_json = client_data;

        Ok(cred)
    }

    fn perform_auth(
        &mut self,
        origin: Url,
        options: PublicKeyCredentialRequestOptions,
        timeout_ms: u32,
    ) -> Result<PublicKeyCredential, WebauthnCError> {
        let client_data = get_to_clientdata(origin, options.challenge.clone());
        let client_data: Vec<u8> = serde_json::to_string(&client_data)
            .map_err(|_| WebauthnCError::Json)?
            .into();
        let client_data_hash = compute_sha256(&client_data).to_vec();
        let mut cred = self.perform_auth(client_data_hash, options, timeout_ms)?;
        cred.response.client_data_json = client_data;
        Ok(cred)
    }
}

#[cfg(any(all(doc, not(doctest)), feature = "ctap2"))]
/// Performs a registration request, using a [MakeCredentialRequest].
///
/// All PIN/UV auth parameters will be ignored, and are processed by
/// [AuthenticatorBackendHashedClientData] in the usual way.
///
/// Returns a [MakeCredentialResponse] as `Vec<u8>` on success. The message may
/// not be identical to what the authenticator actually returned, as it is
/// subject to deserialisation and conversion to and from another structure used
/// by [AuthenticatorBackend].
pub fn perform_register_with_request(
    backend: &mut impl AuthenticatorBackendHashedClientData,
    request: MakeCredentialRequest,
    timeout_ms: u32,
) -> Result<Vec<u8>, WebauthnCError> {
    let options = PublicKeyCredentialCreationOptions {
        rp: request.rp,
        user: request.user,
        challenge: Vec::default(),
        pub_key_cred_params: request.pub_key_cred_params,
        timeout: Some(timeout_ms),
        exclude_credentials: Some(request.exclude_list),
        // TODO
        hints: None,
        attestation: None,
        attestation_formats: None,
        authenticator_selection: None,
        extensions: None,
    };
    let client_data_hash = request.client_data_hash;

    let cred: RegisterPublicKeyCredential =
        backend.perform_register(client_data_hash, options, timeout_ms)?;

    // attestation_object is a MakeCredentialResponse, with string keys
    // rather than u32, we need to convert it.
    let resp: MakeCredentialResponse =
        serde_cbor_2::de::from_slice(cred.response.attestation_object.as_slice())
            .map_err(|_| WebauthnCError::Cbor)?;

    // Write value with u32 keys
    let resp: BTreeMap<u32, Value> = resp.into();
    to_vec_packed(&resp).map_err(|_| WebauthnCError::Cbor)
}

#[cfg(any(all(doc, not(doctest)), feature = "ctap2"))]
/// Performs an authentication request, using a [GetAssertionRequest].
///
/// All PIN/UV auth parameters will be ignored, and are processed by
/// [AuthenticatorBackendHashedClientData] in the usual way.
///
/// Returns a [GetAssertionResponse] as `Vec<u8>` on success. The message may
/// not be identical to what the authenticator actually returned, as it is
/// subject to deserialisation and conversion to and from another structure used
/// by [AuthenticatorBackend]. A user handle, if present, is encoded as the CTAP
/// user entity's `id`. A handle outside the range of 1–64 bytes returns
/// [WebauthnCError::InvalidAssertion].
pub fn perform_auth_with_request(
    backend: &mut impl AuthenticatorBackendHashedClientData,
    request: GetAssertionRequest,
    timeout_ms: u32,
) -> Result<Vec<u8>, WebauthnCError> {
    let options = PublicKeyCredentialRequestOptions {
        challenge: Vec::default(),
        timeout: Some(timeout_ms),
        rp_id: request.rp_id,
        allow_credentials: request.allow_list,
        // TODO
        hints: None,
        user_verification: webauthn_rs_proto::UserVerificationPolicy::Preferred,
        extensions: None,
    };

    let cred = backend.perform_auth(request.client_data_hash, options, timeout_ms)?;
    if cred
        .response
        .user_handle
        .as_deref()
        .is_some_and(|id| !valid_assertion_user_handle(id))
    {
        return Err(WebauthnCError::InvalidAssertion);
    }
    let resp = AssertionWithUser {
        response: GetAssertionResponse {
            credential: Some(PublicKeyCredentialDescriptor {
                type_: cred.type_,
                id: cred.raw_id,
                transports: None,
            }),
            auth_data: Some(cred.response.authenticator_data),
            signature: Some(cred.response.signature),
            number_of_credentials: None,
            user_selected: None,
            large_blob_key: None,
        },
        user_handle: cred.response.user_handle,
    };

    // Write value with u32 keys
    let resp: BTreeMap<u32, Value> = resp.into();
    to_vec_packed(&resp).map_err(|_| WebauthnCError::Cbor)
}

#[cfg(all(test, feature = "ctap2"))]
mod tests {
    use super::*;
    use webauthn_rs_proto::AuthenticatorAssertionResponseRaw;

    struct AssertionBackend(Option<Vec<u8>>);

    impl AuthenticatorBackendHashedClientData for AssertionBackend {
        fn perform_register(
            &mut self,
            _: Vec<u8>,
            _: PublicKeyCredentialCreationOptions,
            _: u32,
        ) -> Result<RegisterPublicKeyCredential, WebauthnCError> {
            Err(WebauthnCError::NotSupported)
        }

        fn perform_auth(
            &mut self,
            _: Vec<u8>,
            _: PublicKeyCredentialRequestOptions,
            _: u32,
        ) -> Result<PublicKeyCredential, WebauthnCError> {
            Ok(PublicKeyCredential {
                id: "EQ".to_owned(),
                raw_id: vec![0x11],
                response: AuthenticatorAssertionResponseRaw {
                    authenticator_data: vec![0x22],
                    client_data_json: Vec::new(),
                    signature: vec![0x33],
                    user_handle: self.0.take(),
                },
                extensions: Default::default(),
                type_: "public-key".to_owned(),
            })
        }
    }

    #[test]
    fn encodes_optional_assertion_user_handle() {
        for user_handle in [None, Some(vec![0x00, 0xff, 0x80])] {
            let expected = user_handle.as_ref().map(|id| {
                Value::Map(BTreeMap::from([(
                    Value::Text("id".to_owned()),
                    Value::Bytes(id.clone()),
                )]))
            });
            let response = encode(user_handle).unwrap();
            let fields: BTreeMap<u32, Value> = serde_cbor_2::from_slice(&response).unwrap();
            assert_eq!(fields.get(&0x04), expected.as_ref());
        }
    }
    fn encode(user_handle: Option<Vec<u8>>) -> Result<Vec<u8>, WebauthnCError> {
        perform_auth_with_request(
            &mut AssertionBackend(user_handle),
            GetAssertionRequest {
                rp_id: "example.com".to_owned(),
                client_data_hash: vec![0; 32],
                allow_list: Vec::new(),
                options: None,
                pin_uv_auth_param: None,
                pin_uv_auth_proto: None,
            },
            1000,
        )
    }

    #[test]
    fn assertion_guard_validates_backend_user_handle() {
        for len in [0, 65] {
            assert!(matches!(
                encode(Some(vec![0x45; len])),
                Err(WebauthnCError::InvalidAssertion)
            ));
        }
        for len in [1, 64] {
            assert!(encode(Some(vec![0x45; len])).is_ok());
        }
    }
}
