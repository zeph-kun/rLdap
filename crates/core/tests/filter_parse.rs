//! Tests purs du parser de filtres SCIM (RFC 7644 §3.4.2.2) et des `path`
//! de PATCH (§3.5.2) : casse, priorité, parenthèses, échappements, refus
//! des opérateurs hors périmètre M2 et des expressions malformées.
//! Aucune base de données : ces tests ne vérifient que l'AST produit.

use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::filter::{parse_filter, parse_path};
use ldap_scim_core::{AttrPath, ScimFilter, ScimValue};

// ------------------------------------------------------------------ helpers

fn path(attr: &str) -> AttrPath {
    AttrPath {
        attr: attr.into(),
        sub_attr: None,
        value_filter: None,
    }
}

fn sub_path(attr: &str, sub: &str) -> AttrPath {
    AttrPath {
        attr: attr.into(),
        sub_attr: Some(sub.into()),
        value_filter: None,
    }
}

fn eq(attr: &str, v: &str) -> ScimFilter {
    ScimFilter::Eq(path(attr), ScimValue::Str(v.into()))
}

fn sub_eq(attr: &str, sub: &str, v: &str) -> ScimFilter {
    ScimFilter::Eq(sub_path(attr, sub), ScimValue::Str(v.into()))
}

fn and(l: ScimFilter, r: ScimFilter) -> ScimFilter {
    ScimFilter::And(Box::new(l), Box::new(r))
}

fn or(l: ScimFilter, r: ScimFilter) -> ScimFilter {
    ScimFilter::Or(Box::new(l), Box::new(r))
}

/// Un valuePath nu (`emails[type eq "work"]`) est un prédicat d'existence :
/// représenté par `Eq(path, Bool(true))`, la valeur booléenne étant un
/// marqueur ignoré par la compilation (→ un seul EXISTS sur l'élément).
fn exists_elem(attr: &str, inner: ScimFilter) -> ScimFilter {
    ScimFilter::Eq(
        AttrPath {
            attr: attr.into(),
            sub_attr: None,
            value_filter: Some(Box::new(inner)),
        },
        ScimValue::Bool(true),
    )
}

fn assert_invalid(result: Result<ScimFilter, DirectoryError>, input: &str) {
    assert!(
        matches!(result, Err(DirectoryError::Invalid(_))),
        "attendu Invalid pour « {input} », obtenu {:?}",
        result
    );
}

// ------------------------------------------------------------ parse_filter

#[test]
fn eq_simple_canonise_lattribut_et_preserve_la_valeur() {
    let f = parse_filter(r#"userName eq "alice""#).unwrap();
    assert_eq!(f, eq("username", "alice"));
    // La valeur n'est PAS canonisée : seule sa casse d'origine est gardée.
    let f = parse_filter(r#"userName eq "Alice""#).unwrap();
    assert_eq!(f, eq("username", "Alice"));
}

#[test]
fn operateurs_et_attributs_insensibles_a_la_casse() {
    assert_eq!(
        parse_filter(r#"UserName EQ "a""#).unwrap(),
        eq("username", "a")
    );
    assert_eq!(
        parse_filter(r#"UserName Eq "a""#).unwrap(),
        eq("username", "a")
    );
    assert_eq!(
        parse_filter(r#"NAME.Formatted EQ "x""#).unwrap(),
        sub_eq("name", "formatted", "x")
    );
}

#[test]
fn mot_cle_trop_long_nest_pas_un_operateur() {
    // « EQu » n'est pas l'opérateur eq (frontière de mot exigée) : refus.
    assert_invalid(parse_filter(r#"UserName EQu "a""#), r#"UserName EQu "a""#);
    assert_invalid(
        parse_filter(r#"userName eq "a" andd b eq "c""#),
        "userName eq \"a\" andd b eq \"c\"",
    );
}

#[test]
fn and_or_insensibles_a_la_casse() {
    let expected = and(eq("a", "1"), eq("b", "2"));
    assert_eq!(parse_filter(r#"a eq "1" AND b eq "2""#).unwrap(), expected);
    assert_eq!(parse_filter(r#"a eq "1" And b eq "2""#).unwrap(), expected);
    assert_eq!(parse_filter(r#"a eq "1" and b eq "2""#).unwrap(), expected);

    let expected = or(eq("a", "1"), eq("b", "2"));
    assert_eq!(parse_filter(r#"a eq "1" OR b eq "2""#).unwrap(), expected);
    assert_eq!(parse_filter(r#"a eq "1" oR b eq "2""#).unwrap(), expected);
}

#[test]
fn and_est_plus_prioritaire_que_or() {
    // RFC 7644 §3.4.2.3 : and > or, sans parenthèses.
    let f = parse_filter(r#"a eq "1" or b eq "2" and c eq "3""#).unwrap();
    assert_eq!(f, or(eq("a", "1"), and(eq("b", "2"), eq("c", "3"))));

    let f = parse_filter(r#"a eq "1" and b eq "2" or c eq "3" and d eq "4""#).unwrap();
    assert_eq!(
        f,
        or(
            and(eq("a", "1"), eq("b", "2")),
            and(eq("c", "3"), eq("d", "4"))
        )
    );
}

#[test]
fn and_associe_a_gauche() {
    let f = parse_filter(r#"a eq "1" and b eq "2" and c eq "3""#).unwrap();
    assert_eq!(f, and(and(eq("a", "1"), eq("b", "2")), eq("c", "3")));
}

#[test]
fn parentheses_explicites_groupent() {
    let f = parse_filter(r#"(a eq "1" or b eq "2") and c eq "3""#).unwrap();
    assert_eq!(f, and(or(eq("a", "1"), eq("b", "2")), eq("c", "3")));

    // Priorité inversée par les parenthèses.
    let f = parse_filter(r#"a eq "1" or (b eq "2" and c eq "3")"#).unwrap();
    assert_eq!(f, or(eq("a", "1"), and(eq("b", "2"), eq("c", "3"))));

    // Imbrication profonde.
    let f = parse_filter(r#"((a eq "1"))"#).unwrap();
    assert_eq!(f, eq("a", "1"));
}

#[test]
fn chaines_avec_echappements() {
    let f = parse_filter(r#"userName eq "a\"b\\c""#).unwrap();
    assert_eq!(
        f,
        ScimFilter::Eq(path("username"), ScimValue::Str("a\"b\\c".into()))
    );
}

#[test]
fn refuse_les_autres_echappements_et_chaines_non_fermees() {
    // RFC 7644 renvoie aux chaînes JSON, mais le contrat M2 n'accepte
    // que \" et \\ : \n n'est pas un échappement valide.
    assert_invalid(parse_filter(r#"x eq "a\nb""#), r#"x eq "a\nb""#);
    assert_invalid(parse_filter(r#"userName eq "abc"#), r#"userName eq "abc"#);
    assert_invalid(parse_filter(r#"userName eq ""#), r#"userName eq ""#);
    // Guillemets simples : pas des chaînes SCIM.
    assert_invalid(parse_filter("userName eq 'a'"), "userName eq 'a'");
}

#[test]
fn booleens_et_nombres() {
    assert_eq!(
        parse_filter("active eq true").unwrap(),
        ScimFilter::Eq(path("active"), ScimValue::Bool(true))
    );
    // Les littéraux ABNF (RFC 5234) sont insensibles à la casse.
    assert_eq!(
        parse_filter("active eq FALSE").unwrap(),
        ScimFilter::Eq(path("active"), ScimValue::Bool(false))
    );
    assert_eq!(
        parse_filter("active eq True").unwrap(),
        ScimFilter::Eq(path("active"), ScimValue::Bool(true))
    );
    assert_eq!(
        parse_filter(r#"x eq 42"#).unwrap(),
        ScimFilter::Eq(path("x"), ScimValue::Number(42.0))
    );
    assert_eq!(
        parse_filter(r#"x eq -1.5e2"#).unwrap(),
        ScimFilter::Eq(path("x"), ScimValue::Number(-150.0))
    );
    assert_eq!(
        parse_filter(r#"x eq 1.5"#).unwrap(),
        ScimFilter::Eq(path("x"), ScimValue::Number(1.5))
    );
}

#[test]
fn sous_attributs_canonises() {
    let f = parse_filter(r#"emails.type eq "work""#).unwrap();
    assert_eq!(f, sub_eq("emails", "type", "work"));

    let f = parse_filter(r#"NAME.Formatted EQ "x""#).unwrap();
    assert_eq!(f, sub_eq("name", "formatted", "x"));

    // Un seul niveau de sous-attribut (attrPath = ATTRNAME *1subAttr).
    assert_invalid(parse_filter(r#"a.b.c eq "x""#), "a.b.c eq \"x\"");
}

#[test]
fn value_path_nu_est_un_predicat_dexistence() {
    let f = parse_filter(r#"emails[type eq "work"]"#).unwrap();
    assert_eq!(f, exists_elem("emails", eq("type", "work")));
}

#[test]
fn value_path_avec_and_sur_sous_attributs() {
    // Le filtre de valeur porte sur le MÊME élément du tableau.
    let f = parse_filter(r#"emails[type eq "work" and value co "x"]"#).unwrap();
    let inner = and(
        ScimFilter::Eq(path("type"), ScimValue::Str("work".into())),
        ScimFilter::Co(path("value"), ScimValue::Str("x".into())),
    );
    assert_eq!(f, exists_elem("emails", inner));
}

#[test]
fn value_path_avec_or_et_parentheses_internes() {
    // Errata 4690/7322 : les filtres de valeur peuvent imbriquer et/ou
    // parenthéser leurs conditions.
    let f = parse_filter(r#"emails[(type eq "work" or type eq "home") and value sw "a"]"#).unwrap();
    let inner = and(
        or(
            ScimFilter::Eq(path("type"), ScimValue::Str("work".into())),
            ScimFilter::Eq(path("type"), ScimValue::Str("home".into())),
        ),
        ScimFilter::Sw(path("value"), ScimValue::Str("a".into())),
    );
    assert_eq!(f, exists_elem("emails", inner));
}

#[test]
fn value_path_avec_sous_attribut_et_comparaison_externe() {
    // emails[type eq "work"].value co "x" : une seule comparaison, le
    // filtre de valeur s'applique à l'élément ciblé par .value.
    let f = parse_filter(r#"emails[type eq "work"].value co "x""#).unwrap();
    assert_eq!(
        f,
        ScimFilter::Co(
            AttrPath {
                attr: "emails".into(),
                sub_attr: Some("value".into()),
                value_filter: Some(Box::new(eq("type", "work"))),
            },
            ScimValue::Str("x".into()),
        )
    );
}

#[test]
fn refuse_tout_autre_operateur() {
    // Hors {eq, co, sw, and, or} → 400 invalidFilter (SPEC.md M2).
    for input in [
        r#"userName ne "a""#,
        r#"userName gt "a""#,
        r#"userName ge "a""#,
        r#"userName lt "a""#,
        r#"userName le "a""#,
        r#"userName ew "a""#,
        r#"userName pr"#,
        r#"userName NE "a""#,
        r#"userName Pr"#,
        r#"userName eq "a" and name pr"#,
    ] {
        assert_invalid(parse_filter(input), input);
    }
}

#[test]
fn refuse_null_et_not_hors_perimetre_m2() {
    // compValue admet null en RFC, mais le contrat AST (ScimValue) n'a pas
    // de littéral Null au M2 : refusé. Idem « not », pas au périmètre M2.
    assert_invalid(parse_filter(r#"userName eq null"#), r#"userName eq null"#);
    assert_invalid(
        parse_filter(r#"not (userName eq "a")"#),
        "not (userName eq \"a\")",
    );
}

#[test]
fn refuse_les_expressions_malformees() {
    for input in [
        "",
        "   ",
        "and",
        "userName",
        "userName eq",
        r#"userName eq "a" "b""#,
        r#"(userName eq "a""#,
        r#"userName eq "a")"#,
        r#"emails[type eq "work""#,
        "emails[]",
        r#"emails[] eq "x""#,
        "userName eq and",
        r#"a eq "1" and"#,
    ] {
        assert_invalid(parse_filter(input), input);
    }
}

#[test]
fn espaces_flexibles_entre_les_jetons() {
    // L'ABNF exige exactement un SP ; on accepte toute séquence d'espaces.
    let f = parse_filter("  userName   eq\t\"alice\"  ").unwrap();
    assert_eq!(f, eq("username", "alice"));
}

// --------------------------------------------------------------- parse_path

#[test]
fn path_attribut_simple_et_sous_attribut() {
    assert_eq!(parse_path("members").unwrap(), path("members"));
    assert_eq!(
        parse_path("name.givenName").unwrap(),
        sub_path("name", "givenname")
    );
    assert_eq!(parse_path("NAME").unwrap(), path("name"));
}

#[test]
fn path_avec_filtre_de_valeur_et_sous_attribut() {
    // RFC 7644 §3.5.2 : PATH = attrPath / valuePath [subAttr].
    let p = parse_path(r#"emails[type eq "work"]"#).unwrap();
    assert_eq!(
        p,
        AttrPath {
            attr: "emails".into(),
            sub_attr: None,
            value_filter: Some(Box::new(eq("type", "work"))),
        }
    );

    let p = parse_path(r#"emails[type eq "work"].value"#).unwrap();
    assert_eq!(
        p,
        AttrPath {
            attr: "emails".into(),
            sub_attr: Some("value".into()),
            value_filter: Some(Box::new(eq("type", "work"))),
        }
    );
}

#[test]
fn path_filtre_de_valeur_avec_and_or_internes() {
    let p = parse_path(r#"emails[type eq "work" and value co "x"]"#).unwrap();
    let inner = and(
        ScimFilter::Eq(
            AttrPath {
                attr: "type".into(),
                sub_attr: None,
                value_filter: None,
            },
            ScimValue::Str("work".into()),
        ),
        ScimFilter::Co(
            AttrPath {
                attr: "value".into(),
                sub_attr: None,
                value_filter: None,
            },
            ScimValue::Str("x".into()),
        ),
    );
    assert_eq!(
        p,
        AttrPath {
            attr: "emails".into(),
            sub_attr: None,
            value_filter: Some(Box::new(inner)),
        }
    );
}

#[test]
fn path_refuse_and_or_et_comparaison_au_premier_niveau() {
    for input in [
        r#"emails.type and active"#,
        r#"emails.type or userName"#,
        r#"emails.type eq "x""#,
        r#"name.givenName eq "a""#,
        "",
        "  ",
        "name.",
        "emails.",
        r#"emails.type.value"#,
    ] {
        let r = parse_path(input);
        assert!(
            matches!(r, Err(DirectoryError::Invalid(_))),
            "attendu Invalid pour le path « {input} », obtenu {:?}",
            r
        );
    }
}
