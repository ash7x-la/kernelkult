use std::collections::HashMap;
use syn::visit_mut::VisitMut;
use syn::{parse_file, Expr, Lit, LitStr};
use quote::quote;
use rand::Rng;

/// A syntax tree visitor that mutates the AST to replace string literals
/// with XOR-encrypted character array constructions and a runtime decoder.
struct StringObfuscatorVisitor {
    pub obfuscated_count: usize,
    pub key: u8,
    is_in_const: bool,
}

impl StringObfuscatorVisitor {
    fn new(key: u8) -> Self {
        Self {
            obfuscated_count: 0,
            key,
            is_in_const: false,
        }
    }
}

impl VisitMut for StringObfuscatorVisitor {
    fn visit_attribute_mut(&mut self, _node: &mut syn::Attribute) {}
    fn visit_macro_mut(&mut self, _node: &mut syn::Macro) {}

    fn visit_item_const_mut(&mut self, node: &mut syn::ItemConst) {
        let old = self.is_in_const;
        self.is_in_const = true;
        syn::visit_mut::visit_item_const_mut(self, node);
        self.is_in_const = old;
    }

    fn visit_item_static_mut(&mut self, node: &mut syn::ItemStatic) {
        let old = self.is_in_const;
        self.is_in_const = true;
        syn::visit_mut::visit_item_static_mut(self, node);
        self.is_in_const = old;
    }

    fn visit_expr_mut(&mut self, node: &mut Expr) {
        if self.is_in_const {
            return;
        }
        
        syn::visit_mut::visit_expr_mut(self, node);

        if let Expr::Lit(expr_lit) = node {
            if let Lit::Str(lit_str) = &expr_lit.lit {
                let original_string = lit_str.value();
                
                if original_string.is_empty() 
                   || original_string == "{}" 
                   || original_string == "\n" 
                   || original_string.starts_with("{{") { // Skip placeholders
                    return;
                }

                // XOR Encrypt
                let encrypted_bytes: Vec<u8> = original_string.into_bytes().iter().map(|b| b ^ self.key).collect();
                let key = self.key;
                
                let tokens = quote! {
                    crate::obfuscation::d(&[#(#encrypted_bytes),*], #key)
                };

                if let Ok(new_expr) = syn::parse2::<Expr>(tokens) {
                    *node = new_expr;
                    self.obfuscated_count += 1;
                }
            }
        }
    }
}

pub struct StringObfuscator;

impl StringObfuscator {
    pub fn process_file(source_code: &str, key: u8) -> Result<(String, usize), String> {
        let mut syntax_tree = parse_file(source_code)
            .map_err(|e| format!("Failed to parse source file: {}", e))?;

        // Prune windows_subsystem attribute from AST to avoid duplicates when we prepend it later
        syntax_tree.attrs.retain(|attr| {
            if let syn::AttrStyle::Inner(_) = attr.style {
                let meta = &attr.meta;
                if let syn::Meta::List(list) = meta {
                    if list.path.is_ident("cfg_attr") {
                        let s = format!("{}", quote!(#attr));
                        if s.contains("windows_subsystem") {
                            return false;
                        }
                    }
                }
            }
            true
        });

        let mut visitor = StringObfuscatorVisitor::new(key);
        visitor.visit_file_mut(&mut syntax_tree);

        let modified_code = quote!(#syntax_tree).to_string();
        Ok((modified_code, visitor.obfuscated_count))
    }

    pub fn generate_helper() -> String {
        r#"
pub fn d(bytes: &[u8], key: u8) -> &'static str {
    let mut b = bytes.to_vec();
    for x in b.iter_mut() { *x ^= key; }
    let s = String::from_utf8(b).unwrap_or_default();
    Box::leak(s.into_boxed_str())
}
"#.to_string()
    }
}
