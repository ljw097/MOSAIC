"""mosaic/browser/i18n.py → src/i18n_table.rs (저장소 루트에서 실행)."""
from mosaic.browser.i18n import STRINGS

out = ["//! 자동 생성: mosaic/browser/i18n.py 에서 (python3 rust/mosaic-browser/gen_i18n.py). 직접 고치지 말 것.\n"]
for lang, tab in STRINGS.items():
    out.append(f"pub const {lang.upper()}: &[(&str, &str)] = &[\n")
    for k, v in tab.items():
        assert '"#' not in v
        out.append(f'    ("{k}", r#"{v}"#),\n')
    out.append("];\n\n")
open("rust/mosaic-browser/src/i18n_table.rs", "w").write("".join(out))
