use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub enum Locale {
    #[serde(rename = "pt-BR")]
    PtBr,
    #[default]
    #[serde(rename = "en-US")]
    EnUs,
}
impl Locale {
    pub fn code(self) -> &'static str {
        match self {
            Self::PtBr => "pt-BR",
            Self::EnUs => "en-US",
        }
    }
    pub fn native(self) -> NativeMessages {
        let catalogs: std::collections::BTreeMap<String, NativeMessages> =
            serde_json::from_str(include_str!("../ui/src/locales/native.json"))
                .expect("compiled native catalogs");
        catalogs
            .into_iter()
            .find(|(key, _)| key == self.code())
            .expect("supported locale")
            .1
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeMessages {
    pub auth_title: String,
    pub auth_prompt: String,
    pub auth_confirm: String,
    pub auth_cancel: String,
    pub unresponsive_title: String,
    pub unresponsive_body: String,
    pub approval_start_title: String,
    pub approval_start_body: String,
    pub approval_terminal_title: String,
    pub approval_terminal_body: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pt_br_and_en_us_load_the_approval_messages() {
        let expected = [
            (
                Locale::EnUs,
                "Waiting for approval",
                "Approve the request for {profile} in your certificate app as soon as possible.",
                "Approval not received",
                "No approval was received for {profile}. Start another attempt in VPN Tray.",
            ),
            (
                Locale::PtBr,
                "Aguardando aprovação",
                "Aprove o pedido de {profile} no app do seu certificado assim que possível.",
                "Aprovação não recebida",
                "Nenhuma aprovação foi recebida para {profile}. Inicie outra tentativa no VPN Tray.",
            ),
        ];
        for (locale, start_title, start_body, terminal_title, terminal_body) in expected {
            let messages = locale.native();
            assert!(!messages.approval_start_title.is_empty());
            assert!(!messages.approval_start_body.is_empty());
            assert!(!messages.approval_terminal_title.is_empty());
            assert!(!messages.approval_terminal_body.is_empty());
            assert_eq!(messages.approval_start_title, start_title);
            assert_eq!(messages.approval_start_body, start_body);
            assert_eq!(messages.approval_terminal_title, terminal_title);
            assert_eq!(messages.approval_terminal_body, terminal_body);
        }
    }

    #[test]
    fn approval_bodies_carry_the_profile_placeholder_once_each() {
        for locale in [Locale::PtBr, Locale::EnUs] {
            let messages = locale.native();
            assert_eq!(messages.approval_start_body.matches("{profile}").count(), 1);
            assert_eq!(
                messages.approval_terminal_body.matches("{profile}").count(),
                1
            );
            assert!(!messages.approval_start_title.contains("{profile}"));
            assert!(!messages.approval_terminal_title.contains("{profile}"));
        }
    }

    #[test]
    fn approval_templates_stay_inside_the_native_limits() {
        for locale in [Locale::PtBr, Locale::EnUs] {
            let messages = locale.native();
            assert!(messages.approval_start_title.chars().count() <= 128);
            assert!(messages.approval_terminal_title.chars().count() <= 128);
            assert!(messages.approval_start_body.chars().count() <= 512);
            assert!(messages.approval_terminal_body.chars().count() <= 512);
        }
    }
}
