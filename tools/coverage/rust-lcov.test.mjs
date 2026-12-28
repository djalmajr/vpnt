// The forms of Rust that the filter of rust-lcov.mjs has to read. It needs no package:
//
//   node --test tools/coverage/rust-lcov.test.mjs
import assert from "node:assert/strict"
import { test } from "node:test"
import { ofProduct, testLines } from "./rust-lcov.mjs"

// Each source ends with a line of the product, so an item read too long is seen too.
const FORMS = [
  ["a module", "#[cfg(test)]\nmod tests {\n    fn a() {}\n}\nfn product() {}", [[1, 4]]],
  ["a module in a file of its own", "#[cfg(test)]\nmod tests;\nfn product() {}", [[1, 2]]],
  ["another attribute between", "#[cfg(test)]\n#[path = \"a.rs\"]\nmod tests;\nfn product() {}", [[1, 3]]],
  ["a function with generic types", "#[cfg(test)]\nfn a<A, B>(x: A) -> B\nwhere\n    A: Into<B>,\n{\n    x.into()\n}\nfn product() {}", [[1, 7]]],
  ["a function that returns a constant in a type", "#[cfg(test)]\nfn a() -> A<{ 1 }> {\n    b()\n}\nfn product() {}", [[1, 4]]],
  ["a function that returns two constants in a type", "#[cfg(test)]\nfn a() -> A<{ 1 }, { 2 }> {\n    b()\n}\nfn product() {}", [[1, 4]]],
  ["a constant with braces", "#[cfg(test)]\nconst A: S = S {\n    a: 1,\n};\nfn product() {}", [[1, 4]]],
  ["a variable over several lines", "fn f() {\n    #[cfg(test)]\n    let a = b\n        .map(|x| {\n            x\n        })\n        .c();\n    product();\n}", [[2, 7]]],
  ["an if with an else", "fn f() {\n    #[cfg(test)]\n    if a {\n        b();\n    } else {\n        c();\n    }\n    product();\n}", [[2, 7]]],
  ["an if let over a struct", "fn f() {\n    #[cfg(test)]\n    if let S { a } = b {\n        c(a);\n    }\n    product();\n}", [[2, 5]]],
  ["a block", "fn f() {\n    #[cfg(test)]\n    {\n        a();\n    }\n    product();\n}", [[2, 5]]],
  ["a field", "struct S {\n    #[cfg(test)]\n    a: u8,\n    product: u8,\n}", [[2, 3]]],
  ["a field with a type over several lines", "struct S {\n    #[cfg(test)]\n    a: Map<\n        K,\n        V,\n    >,\n    product: u8,\n}", [[2, 6]]],
  ["a field with a function in its type", "struct S {\n    #[cfg(test)]\n    a: Box<\n        dyn Fn(A) -> B,\n        C,\n    >,\n    product: u8,\n}", [[2, 6]]],
  ["a match arm with two patterns", "fn f() {\n    match a {\n        #[cfg(test)]\n        S { b } | T { b } => {\n            c(b);\n        }\n        _ => product(),\n    }\n}", [[3, 6]]],
  ["a match arm with a guard", "fn f() {\n    match a {\n        #[cfg(test)]\n        S { b } if b > 1 => {\n            c(b);\n        }\n        _ => product(),\n    }\n}", [[3, 6]]],
  ["a block before an if", "fn f() {\n    #[cfg(test)]\n    {\n        a();\n    }\n    if b {\n        product();\n    }\n}", [[2, 5]]],
  ["an if before another if", "fn f() {\n    #[cfg(test)]\n    if a {\n        b();\n    }\n    if c {\n        product();\n    }\n}", [[2, 5]]],
  ["a value that compares", "fn f() {\n    S {\n        #[cfg(test)]\n        a: b < c,\n        product: d,\n    }\n}", [[3, 4]]],
  ["a test in a condition with others", "#[cfg(all(unix, test))]\nfn a() {}\nfn product() {}", [[1, 2]]],
  ["a condition that a product build can meet", "#[cfg(any(unix, test))]\nfn product() {}", []],
  ["what a test build leaves out", "#[cfg(not(test))]\nfn product() {}", []],
  ["a brace in a text, a character and a comment", "#[cfg(test)]\nfn a<'a>() {\n    b(\"}\", r#\"}\"#, '}'); // }\n    /* } */\n}\nfn product() {}", [[1, 5]]],
  ["the attribute in a text", "const A: &str = \"#[cfg(test)]\";\nfn product() {}", []],
  ["a whole file", "//! Text.\n#![cfg(test)]\nfn a() {}\nfn b() {}", [[1, 4]]],
  ["a whole module, from inside", "fn before() {}\nmod tests {\n    #![cfg(test)]\n    fn a() {}\n}\nfn product() {}", [[2, 5]]],
]

for (const [name, source, lines] of FORMS) test(`finds the lines of ${name}`, () => assert.deepEqual(testLines(source), lines))

test("leaves only the product, with one function for each line", () => {
  const source = "fn product() {\n    a();\n}\n#[cfg(test)]\nmod tests {\n    fn b() {}\n}\n"
  const lcov = "SF:/a.rs\nFN:1,product_u8\nFN:1,product_u16\nFN:6,b\nFNDA:0,product_u8\nFNDA:3,product_u16\nFNDA:1,b\nFNF:3\nFNH:2\nDA:1,3\nDA:2,3\nDA:6,1\nLF:3\nLH:3\nend_of_record\n"
  assert.equal(ofProduct(lcov, () => source), "SF:/a.rs\nFN:1,product\nFNDA:3,product\nDA:1,3\nDA:2,3\nend_of_record\n")
})
