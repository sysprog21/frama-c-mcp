use serde_json::json;

use frama_c_mcp::mcp::server::propose::{already_annotated, function_frame, Frame};

#[test]
fn function_frame_keeps_pointer_writes_and_callee_assigns() {
    let frame = function_frame(&json!({
        "writes": [{"target": "*p", "base": "", "global": false}],
        "callee_assigns": [{
            "function": "leaf",
            "assigns": {"kind": "list", "assigns": [{"target": "*q"}]}
        }]
    }));

    assert!(matches!(frame, Frame::Writes(targets)
        if targets == vec!["*p".to_string(), "*q".to_string()]));
}

#[test]
fn function_frame_omits_local_scalar_writes() {
    let frame = function_frame(&json!({
        "writes": [{"target": "local", "base": "local", "global": false}],
        "callee_assigns": []
    }));

    assert!(matches!(frame, Frame::Writes(targets) if targets.is_empty()));
}

/// The loop marker is built here as "#k<id>"; Frama-C 34 reports the same
/// loop's annotation as "code:#k<id>", and both must match it.
#[test]
fn a_loop_annotation_matches_with_or_without_the_namespace() {
    for reported in ["#k7", "code:#k7"] {
        let annotations = json!([{"kind": "assigns", "kinstr_marker": reported}]);
        assert!(already_annotated(&annotations, "assigns", Some("#k7")), "{reported}");
        assert!(!already_annotated(&annotations, "assigns", Some("#k8")), "{reported}");
        assert!(!already_annotated(&annotations, "assigns", None), "{reported}");
    }
}
