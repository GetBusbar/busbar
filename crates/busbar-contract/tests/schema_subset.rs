// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `json::SchemaCheck` is the engine's own closed subset of JSON Schema 2020-12 (owner ruling DEPENDENCY
//! HEALTH: no jsonschema/fancy-regex/bit-set in a shipped graph). It refuses at compile any keyword it does
//! not implement (fail closed: never a schema checked by less than it says), reads `pattern` with
//! ECMA-262's meaning on a linear-time engine, bounds `$ref` cycles and fan-out, and judges the run-time
//! schemas the engine compiles (secret D_REF_SCHEMA/D_SCHEMA, plane D_PROVIDER_SCHEMA, the ownership
//! schema) as JSON Schema does.

#![cfg(feature = "schema")]

use std::time::{Duration, Instant};

use busbar_contract::json::SchemaCheck;

fn check(schema: &str) -> SchemaCheck {
    SchemaCheck::new(schema.as_bytes()).unwrap_or_else(|error| panic!("{schema}: {error}"))
}

fn valid(schema: &str, instance: &str) -> bool {
    check(schema).is_valid(instance.as_bytes())
}

#[test]
fn a_keyword_outside_the_subset_refuses_the_schema() {
    for schema in [
        r#"{"type":"string","format":"email"}"#,
        r#"{"type":"number","multipleOf":2}"#,
        r#"{"type":"array","prefixItems":[{"type":"string"}]}"#,
        r#"{"type":"array","contains":{"type":"string"}}"#,
        r#"{"type":"object","unevaluatedProperties":false}"#,
        r#"{"type":"object","dependentRequired":{"a":["b"]}}"#,
        r#"{"type":"object","dependentSchemas":{"a":{"required":["b"]}}}"#,
        r#"{"$id":"https://example.com/s","type":"object"}"#,
        r#"{"$anchor":"a","type":"object"}"#,
        r##"{"$dynamicRef":"#a"}"##,
        r#"{"type":"string","maxLenght":3}"#,
        r#"{"type":"object","nullable":true}"#,
        r#"{"type":"object","properties":{"a":{"type":"string","format":"uri"}}}"#,
        r#"{"anyOf":[{"type":"string"},{"contains":{"const":1}}]}"#,
        r#"{"$defs":{"unused":{"format":"date"}},"type":"object"}"#,
        r#"{"$schema":"http://json-schema.org/draft-07/schema#","type":"object"}"#,
        r#"{"$schema":"http://json-schema.org/draft-04/schema#"}"#,
        r#"{"$ref":"https://example.com/other.json"}"#,
        r#"{"$ref":"other.json#/a"}"#,
        r##"{"$ref":"#/$defs/missing"}"##,
        r#"{"type":"array","items":[{"type":"string"}]}"#,
        r#"{"type":"strin"}"#,
        r#"{"required":["a","a"]}"#,
        r#"{"minLength":-1}"#,
    ] {
        assert!(
            SchemaCheck::new(schema.as_bytes()).is_err(),
            "accepted outside the subset: {schema}"
        );
    }
}

#[test]
fn a_pattern_construct_outside_the_ecma_subset_refuses_the_schema() {
    for pattern in [
        "(?=a)b",
        "(?!a)b",
        "(?<=a)b",
        "(?<!a)b",
        r"(a)\1",
        r"(?<n>a)\k<n>",
        r"\bword\b",
        r"\p{L}",
        "(?i)abc",
        "[]",
        "[^]",
        "[a--b]",
        "(",
    ] {
        let schema = format!(
            r#"{{"type":"string","pattern":{}}}"#,
            busbar_contract::json::to_string(pattern).unwrap()
        );
        assert!(
            SchemaCheck::new(schema.as_bytes()).is_err(),
            "pattern accepted: {pattern}"
        );
        let properties = format!(
            r#"{{"type":"object","patternProperties":{{{}:true}}}}"#,
            busbar_contract::json::to_string(pattern).unwrap()
        );
        assert!(
            SchemaCheck::new(properties.as_bytes()).is_err(),
            "patternProperties accepted: {pattern}"
        );
    }
}

#[test]
fn a_pattern_keeps_its_ecma_262_meaning() {
    let matches = |pattern: &str, text: &str| {
        let schema = format!(
            r#"{{"type":"string","pattern":{}}}"#,
            busbar_contract::json::to_string(pattern).unwrap()
        );
        valid(&schema, &busbar_contract::json::to_string(text).unwrap())
    };
    // `\d` and `\w` are ASCII in ECMA-262.
    assert!(matches(r"^\d+$", "042"));
    assert!(!matches(r"^\d+$", "\u{0663}"));
    assert!(!matches(r"^\w+$", "é"));
    assert!(matches(r"^\W$", "é"));
    // `\s` is ECMA's white space and line terminators: U+FEFF is one, U+0085 is not.
    assert!(matches(r"^\s$", "\u{feff}"));
    assert!(!matches(r"^\s$", "\u{85}"));
    assert!(matches(r"^\S$", "\u{85}"));
    // `.` excludes the four line terminators.
    assert!(!matches("^.$", "\u{2028}"));
    assert!(!matches("^.$", "\r"));
    assert!(matches("^.$", "\u{85}"));
    // Search, not a whole-string match; `$` is the end of input.
    assert!(matches("b", "abc"));
    assert!(!matches("^b", "abc"));
    // Annex B literals and escapes.
    assert!(matches("^a{b$", "a{b"));
    assert!(matches("^a{2}$", "aa"));
    assert!(matches("^a}]$", "a}]"));
    assert!(matches(r"^[\[&~]+$", "[&~"));
    assert!(matches(r"^A\x42\cJ$", "AB\n"));
    assert!(matches(r"^[\b]$", "\u{8}"));
    assert!(matches(r"^\/\-\.$", "/-."));
    assert!(matches("^(?:ab)+(?<tail>c)$", "ababc"));
    // The run-time schemas' own patterns.
    let env = r"^[^=\u0000]*[^=\u0000\s][^=\u0000]*$";
    assert!(matches(env, "KEY_1"));
    assert!(!matches(env, "   "));
    assert!(!matches(env, "A=B"));
    assert!(!matches(env, "A\u{0}"));
    assert!(matches(r"^/[^\u0000]*$", "/run/secret"));
    assert!(!matches(r"^/[^\u0000]*$", "relative"));
    assert!(matches(r"\S", " x "));
    assert!(!matches(r"\S", " \t "));
    assert!(matches("^[A-Za-z0-9._-]+$", "gpt-4.1_mini"));
    assert!(matches("^[Xx]-[Aa][Pp][Ii]$", "X-Api"));
}

#[test]
fn a_pattern_is_matched_in_linear_time() {
    let schema = check(r#"{"type":"string","pattern":"^(a+)+$"}"#);
    let text = format!("\"{}!\"", "a".repeat(100_000));
    let started = Instant::now();
    assert!(!schema.is_valid(text.as_bytes()));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_reference_cycle_or_fan_out_is_refused_not_followed_forever() {
    for schema in [
        r##"{"$ref":"#"}"##,
        r##"{"$defs":{"a":{"$ref":"#/$defs/b"},"b":{"$ref":"#/$defs/a"}},"$ref":"#/$defs/a"}"##,
        r##"{"not":{"$ref":"#"}}"##,
        r##"{"anyOf":[{"$ref":"#"}]}"##,
    ] {
        let schema = check(schema);
        assert!(!schema.is_valid(b"{}"));
        assert!(schema.validate(b"{}").is_err());
    }
    // 2^40 paths through a chain of `anyOf`s: the step budget refuses it promptly; a `not` around it does
    // not turn the refusal into an acceptance.
    let mut defs = Vec::new();
    for level in 0..40 {
        defs.push(format!(
            r##""d{level}":{{"anyOf":[{{"$ref":"#/$defs/d{next}"}},{{"$ref":"#/$defs/d{next}"}}]}}"##,
            next = level + 1
        ));
    }
    defs.push(r#""d40":false"#.to_owned());
    for wrap in [
        r##""$ref":"#/$defs/d0""##,
        r##""not":{"$ref":"#/$defs/d0"}"##,
    ] {
        let schema = format!(r#"{{"$defs":{{{}}},{wrap}}}"#, defs.join(","));
        let schema = check(&schema);
        let started = Instant::now();
        assert!(!schema.is_valid(b"1"), "{wrap}");
        assert!(started.elapsed() < Duration::from_secs(10), "{wrap}");
    }
}

#[test]
fn the_run_time_schemas_compile_and_judge_as_json_schema() {
    // busbar-secret-file D_REF_SCHEMA and D_SCHEMA.
    let file = r#"{"type":"object","required":["path"],"additionalProperties":false,"properties":{"path":{"type":"string","pattern":"^/[^\\u0000]*$"}}}"#;
    assert!(valid(file, r#"{"path":"/etc/secret"}"#));
    assert!(!valid(file, r#"{"path":"etc"}"#));
    assert!(!valid(file, r#"{"path":"/a","x":1}"#));
    assert!(!valid(file, "{}"));
    let instance = r#"{"type":"object","maxProperties":0,"additionalProperties":false}"#;
    assert!(valid(instance, "{}"));
    assert!(!valid(instance, r#"{"a":1}"#));
    // busbar-secret-c D_SCHEMA: annotations and `x-` extensions are accepted, never asserted.
    let c = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false,"required":["values"],"properties":{"values":{"type":"object","propertyNames":{"type":"string","minLength":1,"maxLength":4,"x-maxUtf8Bytes":4},"additionalProperties":{"type":"string","minLength":1,"maxLength":4,"writeOnly":true},"writeOnly":true,"description":"d"}},"x-maxSettingsBytes":64,"x-maxJsonDepth":4,"description":"d"}"#;
    assert!(valid(c, r#"{"values":{}}"#));
    assert!(valid(c, r#"{"values":{"k":"v"}}"#));
    assert!(!valid(c, r#"{"values":{"":"v"}}"#));
    assert!(!valid(c, r#"{"values":{"k":"vvvvv"}}"#));
    assert!(!valid(c, "{}"));
    // busbar-plane-llm D_PROVIDER_SCHEMA's shape: patternProperties, anyOf, enum, minimum, items.
    let provider = r#"{"type":"object","additionalProperties":false,"properties":{"path":{"type":"string","pattern":"^/"},"error_map":{"type":"object","additionalProperties":{"type":"string"}},"max_output_key":{"enum":["max_tokens","max_completion_tokens"]},"model_capabilities":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["models"],"properties":{"models":{"type":"array","items":{"type":"string"}}}}}},"patternProperties":{"^[Xx]-[Tt]$":{"type":"string","pattern":"^[A-Za-z0-9._-]+$"},"^timeout$":{"type":"integer","minimum":0},"^betas$":{"anyOf":[{"type":"string","minLength":1},{"type":"array","minItems":1,"items":{"type":"string","pattern":"^[A-Za-z0-9._-]+$"}}]}}}"#;
    assert!(valid(
        provider,
        r#"{"path":"/v1","X-T":"a.b","timeout":30,"betas":["x"],"model_capabilities":[{"models":["m"]}]}"#
    ));
    assert!(valid(provider, r#"{"x-t":"ok","timeout":1.0,"betas":"x"}"#));
    assert!(!valid(provider, r#"{"timeout":-1}"#));
    assert!(!valid(provider, r#"{"timeout":1.5}"#));
    assert!(!valid(provider, r#"{"betas":[]}"#));
    assert!(!valid(provider, r#"{"X-T":"a b"}"#));
    assert!(!valid(provider, r#"{"max_output_key":"tokens"}"#));
    assert!(!valid(provider, r#"{"other":1}"#));
    assert!(!valid(provider, r#"{"model_capabilities":[{}]}"#));
    // The ownership schema the plane catalog builds: boolean subschemas.
    let ownership = r#"{"type":"object","properties":{"path":true},"patternProperties":{"^[Xx]-[Tt]$":true},"additionalProperties":false}"#;
    assert!(valid(ownership, r#"{"path":null}"#));
    assert!(valid(ownership, r#"{"x-T":null}"#));
    assert!(!valid(ownership, r#"{"base_url":null}"#));
    // busbar-secret-vault D_SCHEMA's shape: oneOf of exclusive shapes, numeric bounds.
    let vault = r#"{"type":"object","oneOf":[{"required":["token"],"properties":{"token":{"type":"string","pattern":"\\S"}}},{"required":["role"],"properties":{"role":{"type":"string","minLength":1},"ttl":{"type":"integer","minimum":1,"maximum":86400}}}]}"#;
    assert!(valid(vault, r#"{"token":"t"}"#));
    assert!(valid(vault, r#"{"role":"r","ttl":60}"#));
    assert!(!valid(vault, r#"{"token":"t","role":"r"}"#));
    assert!(!valid(vault, r#"{"role":"r","ttl":0}"#));
    assert!(!valid(vault, r#"{"token":" "}"#));
    assert!(!valid(vault, "{}"));
}

#[test]
fn the_remaining_subset_keywords_judge_as_json_schema() {
    let all = r#"{"allOf":[{"type":"object"},{"required":["a"]}],"not":{"required":["b"]},"if":{"properties":{"a":{"const":1}}},"then":{"required":["c"]},"else":{"properties":{"c":false}},"minProperties":1}"#;
    assert!(valid(all, r#"{"a":1,"c":0}"#));
    assert!(valid(all, r#"{"a":2}"#));
    assert!(!valid(all, r#"{"a":2,"c":0}"#));
    assert!(!valid(all, r#"{"a":1}"#));
    assert!(!valid(all, r#"{"a":1,"c":0,"b":0}"#));
    assert!(!valid(all, "[]"));
    let unique = r#"{"type":"array","uniqueItems":true,"maxItems":3}"#;
    assert!(valid(unique, r#"[1,"1",{"a":1}]"#));
    assert!(!valid(unique, "[1,1.0]"));
    assert!(!valid(unique, r#"[{"a":[1]},{"a":[1.0]}]"#));
    assert!(!valid(unique, "[1,2,3,4]"));
    assert!(valid(r#"{"enum":[1,"a",null]}"#, "1.0"));
    assert!(!valid(r#"{"enum":[1,"a",null]}"#, "false"));
    assert!(valid(r#"{"const":{"a":[1,2]}}"#, r#"{"a":[1,2.0]}"#));
    assert!(!valid(r#"{"const":{"a":[1,2]}}"#, r#"{"a":[2,1]}"#));
    assert!(valid(r#"{"type":["integer","null"]}"#, "null"));
    assert!(valid(r#"{"type":"integer"}"#, "-0"));
    assert!(valid(r#"{"type":"integer"}"#, "1e2"));
    assert!(!valid(r#"{"type":"integer"}"#, "1.5"));
    assert!(valid(
        r#"{"type":"number","exclusiveMinimum":0,"exclusiveMaximum":1}"#,
        "0.5"
    ));
    assert!(!valid(r#"{"type":"number","exclusiveMinimum":0}"#, "0"));
    // Bounds compare exactly, never through binary64.
    assert!(valid(
        r#"{"maximum":18446744073709551615}"#,
        "18446744073709551615"
    ));
    assert!(!valid(
        r#"{"maximum":18446744073709551614}"#,
        "18446744073709551615"
    ));
    assert!(!valid(
        r#"{"minimum":-9223372036854775807}"#,
        "-9223372036854775808"
    ));
    assert!(!valid(
        r#"{"maximum":9007199254740992}"#,
        "9007199254740993"
    ));
    assert!(valid(r#"{"maximum":0.5}"#, "0"));
    assert!(!valid(r#"{"minimum":0.5}"#, "0"));
    // Length counts code points.
    assert!(valid(r#"{"maxLength":1}"#, r#""é""#));
    // `$ref` siblings apply, and a JSON Pointer reaches any schema in the document.
    let refs = r##"{"$defs":{"s":{"type":"string"},"a/b~c":{"minLength":2}},"properties":{"x":{"$ref":"#/$defs/s","maxLength":3},"y":{"$ref":"#/$defs/a~1b~0c"},"z":{"$ref":"#/properties/x"}}}"##;
    assert!(valid(refs, r#"{"x":"abc","y":"ab","z":"ab"}"#));
    assert!(!valid(refs, r#"{"x":"abcd"}"#));
    assert!(!valid(refs, r#"{"x":1}"#));
    assert!(!valid(refs, r#"{"y":"a"}"#));
    assert!(!valid(refs, r#"{"z":2}"#));
    // Not JSON is not valid; the schema's last duplicate key wins.
    assert!(!valid(r#"{"type":"object"}"#, "{"));
    assert!(valid(r#"{"type":"string","type":"object"}"#, "{}"));
}

#[test]
fn a_refusal_names_the_instance_and_keyword_paths() {
    let schema = check(
        r#"{"type":"object","required":["a"],"properties":{"a":{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer"},"e":{"enum":["x"]}}},"l":{"type":"array","items":{"type":"string"}}}}"#,
    );
    let paths = |text: &str| schema.validation_paths(text.as_bytes()).unwrap_err();
    assert_eq!(paths("{}"), (String::new(), "/required".to_owned()));
    assert_eq!(
        paths(r#"{"a":{"n":"SECRET"}}"#),
        (
            "/a/n".to_owned(),
            "/properties/a/properties/n/type".to_owned()
        )
    );
    assert_eq!(
        paths(r#"{"a":{"e":"SECRET"}}"#),
        (
            "/a/e".to_owned(),
            "/properties/a/properties/e/enum".to_owned()
        )
    );
    assert_eq!(
        paths(r#"{"a":{"SECRET":1}}"#),
        (
            "/a".to_owned(),
            "/properties/a/additionalProperties".to_owned()
        )
    );
    assert_eq!(
        paths(r#"{"a":{},"l":["s",2]}"#),
        ("/l/1".to_owned(), "/properties/l/items/type".to_owned())
    );
    assert_eq!(paths("{"), (String::new(), "/parse".to_owned()));
    assert!(!format!("{:?}", paths(r#"{"a":{"n":"SECRET"}}"#)).contains("SECRET"));
    let refusal = schema.validate(br#"{"a":{"n":"x"}}"#).unwrap_err();
    assert!(refusal.starts_with("/a/n: "), "{refusal}");
    let refusal = schema.validate(b"{}").unwrap_err();
    assert!(
        refusal.contains("\"a\" is a required property"),
        "{refusal}"
    );
    assert!(schema.validate(br#"{"a":{"n":1}}"#).is_ok());
}

#[test]
fn review_edges_keep_ecma_meaning_and_limits() {
    let pattern = |pattern: &str| {
        format!(
            r#"{{"type":"string","pattern":{}}}"#,
            busbar_contract::json::to_string(pattern).unwrap()
        )
    };
    // Annex B: a range with a set escape at an end is the set and a literal `-`.
    let range = pattern(r"^[0-\d]$");
    assert!(valid(&range, r#""5""#));
    assert!(valid(&range, r#""-""#));
    assert!(valid(&range, r#""0""#));
    assert!(!valid(&range, r#""A]""#));
    assert!(!valid(&range, r#""A""#));
    let range = pattern(r"^[\s-z]+$");
    assert!(valid(&range, r#"" -z""#));
    assert!(!valid(&range, r#""a""#));
    // ECMA's SyntaxErrors stay refusals: stacked or anchor quantifiers.
    for bad in ["a**", "a{2}{3}", "a+*", "^*", "$+", "*a", "(|+)", "a??+"] {
        assert!(
            SchemaCheck::new(pattern(bad).as_bytes()).is_err(),
            "pattern accepted: {bad}"
        );
    }
    for good in ["a*?", "a{2,}?", "(a)+", "[a]{2}", r"\d+", "a|b*"] {
        assert!(
            SchemaCheck::new(pattern(good).as_bytes()).is_ok(),
            "pattern refused: {good}"
        );
    }
    // uniqueItems is linear: a large distinct array is accepted, a late duplicate is found.
    let unique = r#"{"type":"array","uniqueItems":true}"#;
    let items: Vec<String> = (0..20_000).map(|i| i.to_string()).collect();
    assert!(valid(unique, &format!("[{}]", items.join(","))));
    assert!(!valid(unique, &format!("[{},19999.0]", items.join(","))));
    assert!(valid(
        unique,
        r#"[{"a":1,"b":2},{"a":1,"b":3},"s1:a",["s1:a"]]"#
    ));
    assert!(!valid(unique, r#"[{"a":1,"b":2},{"b":2.0,"a":1}]"#));
    assert!(valid(unique, "[0.5,0.25,1e300,-0.5]"));
    assert!(!valid(unique, "[0,-0.0]"));
    // A limit reached is reported at a fixed keyword path, never as a pass.
    let cycle = check(r##"{"$ref":"#"}"##);
    let (instance, keyword) = cycle.validation_paths(b"{}").unwrap_err();
    assert_eq!((instance.as_str(), keyword.as_str()), ("", "/limit"));
}
