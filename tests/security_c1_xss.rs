use std::fs;
use std::path::Path;

#[test]
fn test_no_unsafe_innerhtml_or_inline_scripts_in_templates() {
    let templates_dir = Path::new("templates");
    for entry in fs::read_dir(templates_dir).expect("read templates dir") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("html") {
            continue;
        }
        let content = fs::read_to_string(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy();
        if name == "htmx.min.js" {
            continue;
        }

        assert!(
            !content.contains("innerHTML"),
            "Template {name} must not contain innerHTML"
        );
        assert!(
            !content.contains("outerHTML"),
            "Template {name} must not contain outerHTML"
        );
        assert!(
            !content.contains("insertAdjacentHTML"),
            "Template {name} must not contain insertAdjacentHTML"
        );
        assert!(
            !content.contains("document.write"),
            "Template {name} must not contain document.write"
        );
        assert!(
            !content.contains("<script>"),
            "Template {name} must not contain inline <script> blocks"
        );
        assert!(
            !content.contains("onclick="),
            "Template {name} must not contain inline onclick= handlers"
        );
    }
}

#[test]
fn test_no_unsafe_innerhtml_in_static_js() {
    let js_dir = Path::new("static/js");
    assert!(js_dir.exists(), "static/js directory must exist");
    for entry in fs::read_dir(js_dir).expect("read static/js dir") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("js") {
            continue;
        }
        let content = fs::read_to_string(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy();
        if name == "htmx.min.js" {
            continue;
        }

        assert!(
            !content.contains("innerHTML"),
            "JS file {name} must not use innerHTML"
        );
        assert!(
            !content.contains("outerHTML"),
            "JS file {name} must not use outerHTML"
        );
        assert!(
            !content.contains("insertAdjacentHTML"),
            "JS file {name} must not use insertAdjacentHTML"
        );
        assert!(
            !content.contains("document.write"),
            "JS file {name} must not use document.write"
        );
    }
}

#[test]
fn test_module_template_has_no_safe_in_js_and_uses_data_attr() {
    let content = fs::read_to_string("templates/module.html").expect("read module.html");
    assert!(!content.contains("innerHTML"));
    assert!(content.contains("data-api-endpoint="));
    assert!(content.contains("/static/js/module.js"));
}
