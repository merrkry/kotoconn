use kotoconn_typescript::transpile;

#[test]
fn rejects_parser_and_semantic_errors() {
    for source in ["const x: =", "const x = 1; const x = 2;"] {
        let error = transpile("broken.ts", source).unwrap_err();
        assert_eq!(error.filename, "broken.ts");
        assert!(!error.diagnostics.is_empty());
    }
}

#[test]
fn emits_inline_source_map() {
    let source =
        "type Unused = {\n  a: string;\n  b: number;\n};\nexport const value: number = 1;\n";
    let code = transpile("policy.ts", source).unwrap();
    assert!(
        code.contains("\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,"),
        "expected inline source map in:\n{code}"
    );
}
