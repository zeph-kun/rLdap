//! Tests purs de la compilation SQL : clause exacte pour les cas du
//! contrat, positions des placeholders (1-based après push), liste
//! blanche des attributs, typage des valeurs, UUID eq uniquement, et
//! garantie structurelle anti-injection (aucune valeur utilisateur
//! n'apparaît jamais dans la clause, uniquement dans les binds).

use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::filter::{SqlBind, compile_group_filter, compile_user_filter, parse_filter};
use ldap_scim_core::{AttrPath, ScimFilter, ScimValue};

// ------------------------------------------------------------------ helpers

fn compile_user(input: &str) -> Result<(String, Vec<SqlBind>), DirectoryError> {
    let f = parse_filter(input)?;
    let mut binds = Vec::new();
    let clause = compile_user_filter(&f, &mut binds)?;
    Ok((clause, binds))
}

fn compile_group(input: &str) -> Result<(String, Vec<SqlBind>), DirectoryError> {
    let f = parse_filter(input)?;
    let mut binds = Vec::new();
    let clause = compile_group_filter(&f, &mut binds)?;
    Ok((clause, binds))
}

fn assert_invalid_user(input: &str) {
    let r = compile_user(input);
    assert!(
        matches!(r, Err(DirectoryError::Invalid(_))),
        "attendu Invalid pour « {input} », obtenu {:?}",
        r.map(|(c, _)| c)
    );
}

fn assert_invalid_group(input: &str) {
    let r = compile_group(input);
    assert!(
        matches!(r, Err(DirectoryError::Invalid(_))),
        "attendu Invalid pour « {input} », obtenu {:?}",
        r.map(|(c, _)| c)
    );
}

fn assert_text_bind(binds: &[SqlBind], idx: usize, expected: &str, ctx: &str) {
    assert!(
        matches!(&binds[idx], SqlBind::Text(t) if t == expected),
        "{ctx} : bind ${} attendu Text({expected:?}), obtenu {:?}",
        idx + 1,
        binds
    );
}

// -------------------------------------------------------------- le contrat

#[test]
fn eq_pousse_la_valeur_puis_reference_son_placeholder() {
    // Exemple du contrat : binds vide, userName eq "alice" → $1.
    let (clause, binds) = compile_user(r#"userName eq "alice""#).unwrap();
    assert_eq!(clause, "lower(u.user_name) = lower($1)");
    assert_eq!(binds.len(), 1);
    assert_text_bind(&binds, 0, "alice", "userName eq");
}

#[test]
fn les_placeholders_sont_numerotes_apres_push() {
    // Des binds préexistants décalent la numérotation : N = position
    // 1-based dans binds APRÈS push.
    let f = parse_filter(r#"userName eq "alice""#).unwrap();
    let mut binds = vec![SqlBind::Text("préexistant".into())];
    let clause = compile_user_filter(&f, &mut binds).unwrap();
    assert_eq!(clause, "lower(u.user_name) = lower($2)");
    assert_eq!(binds.len(), 2);
}

#[test]
fn cas_crucial_un_seul_exists_les_deux_conditions_sur_le_meme_email() {
    // emails[type eq "work" and value co "bob@"] : UN EXISTS, les deux
    // conditions portent sur le MÊME élément e (SPEC.md M2).
    let (clause, binds) = compile_user(r#"emails[type eq "work" and value co "bob@"]"#).unwrap();
    assert_eq!(
        clause,
        concat!(
            "EXISTS (SELECT 1 FROM jsonb_array_elements(u.emails) e ",
            "WHERE (lower(e->>'type') = lower($1) AND ",
            "lower(e->>'value') LIKE $2 ESCAPE '\\'))"
        )
    );
    assert_eq!(binds.len(), 2);
    assert_text_bind(&binds, 0, "work", "type eq");
    assert_text_bind(&binds, 1, "%bob@%", "value co (bind déjà wrappé, échappé)");
    // Un seul EXISTS : aucune seconde sous-requête.
    assert_eq!(clause.matches("EXISTS").count(), 1);
}

#[test]
fn cas_deux_conditions_independantes_deux_exists() {
    // emails.type eq "work" and emails.value co "bob@" : DEUX EXISTS,
    // qui peuvent matcher deux emails différents du même utilisateur.
    let (clause, binds) =
        compile_user(r#"emails.type eq "work" and emails.value co "bob@""#).unwrap();
    assert_eq!(
        clause,
        concat!(
            "(EXISTS (SELECT 1 FROM jsonb_array_elements(u.emails) e ",
            "WHERE lower(e->>'type') = lower($1)) AND ",
            "EXISTS (SELECT 1 FROM jsonb_array_elements(u.emails) e ",
            "WHERE lower(e->>'value') LIKE $2 ESCAPE '\\'))"
        )
    );
    assert_eq!(binds.len(), 2);
    assert_eq!(clause.matches("EXISTS").count(), 2);
}

#[test]
fn emails_type_seul_compilable_en_un_exists() {
    let (clause, binds) = compile_user(r#"emails.type eq "work""#).unwrap();
    assert_eq!(
        clause,
        "EXISTS (SELECT 1 FROM jsonb_array_elements(u.emails) e WHERE lower(e->>'type') = lower($1))"
    );
    assert_eq!(binds.len(), 1);
}

#[test]
fn value_path_avec_sous_attribut_reste_un_seul_exists() {
    // emails[type eq "work"].value co "x" : filtre de valeur + comparaison
    // externe sur .value → un seul EXISTS, conditions sur le même élément.
    let (clause, binds) = compile_user(r#"emails[type eq "work"].value co "x""#).unwrap();
    assert_eq!(
        clause,
        concat!(
            "EXISTS (SELECT 1 FROM jsonb_array_elements(u.emails) e ",
            "WHERE lower(e->>'type') = lower($1) AND ",
            "lower(e->>'value') LIKE $2 ESCAPE '\\')"
        )
    );
    assert_eq!(binds.len(), 2);
}

#[test]
fn co_et_sw_bindent_une_valeur_wrapee_et_echappee() {
    let (clause, binds) = compile_user(r#"userName sw "Al""#).unwrap();
    assert_eq!(clause, "lower(u.user_name) LIKE $1 ESCAPE '\\'");
    assert_text_bind(&binds, 0, "al%", "sw (minuscules + %)");

    // Les jokers LIKE de la valeur sont des littéraux, pas des wildcards.
    let (clause, binds) = compile_user(r#"userName co "a%b_c""#).unwrap();
    assert_eq!(clause, "lower(u.user_name) LIKE $1 ESCAPE '\\'");
    assert_text_bind(&binds, 0, "%a\\%b\\_c%", "co (échappement de % _ \\)");
}

#[test]
fn aucune_valeur_utilisateur_ne_concatene_dans_la_clause() {
    // Injection classique : la valeur reste dans le bind, la clause ne
    // contient que des placeholders et des littéraux SQL.
    let (clause, binds) = compile_user(r#"userName eq "alice' OR '1'='1""#).unwrap();
    assert_eq!(clause, "lower(u.user_name) = lower($1)");
    assert!(
        !clause.contains("OR"),
        "la clause ne doit pas contenir la valeur"
    );
    assert_text_bind(&binds, 0, "alice' OR '1'='1", "eq injection");

    let (clause, binds) = compile_user(r#"userName co "%' or 1=1--""#).unwrap();
    assert_eq!(clause, "lower(u.user_name) LIKE $1 ESCAPE '\\'");
    assert!(
        !clause.contains("1=1"),
        "la clause ne doit pas contenir la valeur"
    );
    assert_text_bind(&binds, 0, "%\\%' or 1=1--%", "co injection");
}

#[test]
fn attributs_case_exact_comparent_en_binaire_sensible() {
    // externalId et employeeNumber sont caseExact : pas de lower().
    let (clause, binds) = compile_user(r#"externalId eq "IdP-42""#).unwrap();
    assert_eq!(clause, "u.external_id = $1");
    assert_text_bind(&binds, 0, "IdP-42", "externalId eq");

    let (clause, binds) = compile_user(r#"employeeNumber co "00""#).unwrap();
    assert_eq!(clause, "u.employee_number LIKE $1 ESCAPE '\\'");
    assert_text_bind(&binds, 0, "%00%", "employeeNumber co");
}

#[test]
fn booleens_sur_active_et_emails_primary() {
    let (clause, binds) = compile_user("active eq true").unwrap();
    assert_eq!(clause, "u.active = $1");
    assert!(matches!(binds[0], SqlBind::Bool(true)));

    // emails.primary : booléen d'un élément jsonb.
    let (clause, binds) = compile_user("emails.primary eq true").unwrap();
    assert_eq!(
        clause,
        "EXISTS (SELECT 1 FROM jsonb_array_elements(u.emails) e WHERE (e->>'primary')::boolean = $1)"
    );
    assert!(matches!(binds[0], SqlBind::Bool(true)));
}

#[test]
fn uuid_eq_uniquement_et_valeur_canonisee() {
    let (clause, binds) = compile_user(r#"id eq "11111111-1111-1111-1111-111111111111""#).unwrap();
    assert_eq!(clause, "u.id = $1::uuid");
    assert_text_bind(&binds, 0, "11111111-1111-1111-1111-111111111111", "id eq");

    // La casse/le format d'entrée n'importe pas : bind canonique.
    let (_, binds) = compile_user(r#"id eq "AAAAAAAA-BBBB-CCCC-DDDD-111111111111""#).unwrap();
    assert_text_bind(
        &binds,
        0,
        "aaaaaaaa-bbbb-cccc-dddd-111111111111",
        "id eq casse",
    );

    // groups.value : appartenance vérifiée dans memberships.
    let (clause, binds) =
        compile_user(r#"groups.value eq "aaaa1111-1111-1111-1111-111111111111""#).unwrap();
    assert_eq!(
        clause,
        "EXISTS (SELECT 1 FROM memberships mg WHERE mg.user_id = u.id AND mg.group_id = $1::uuid)"
    );
    assert_eq!(binds.len(), 1);
}

#[test]
fn compilation_group_sur_alias_g() {
    let (clause, binds) = compile_group(r#"displayName eq "engineering""#).unwrap();
    assert_eq!(clause, "lower(g.display_name) = lower($1)");
    assert_eq!(binds.len(), 1);

    let (clause, _) = compile_group(r#"externalId eq "grp-1""#).unwrap();
    assert_eq!(clause, "g.external_id = $1");

    let (clause, binds) =
        compile_group(r#"members.value eq "11111111-1111-1111-1111-111111111111""#).unwrap();
    assert_eq!(
        clause,
        "EXISTS (SELECT 1 FROM memberships m WHERE m.group_id = g.id AND m.user_id = $1::uuid)"
    );
    assert_eq!(binds.len(), 1);

    // Filtre de valeur sur members : même EXISTS que members.value eq.
    let (clause_vf, binds_vf) =
        compile_group(r#"members[value eq "11111111-1111-1111-1111-111111111111"]"#).unwrap();
    let (clause_sub, binds_sub) =
        compile_group(r#"members.value eq "11111111-1111-1111-1111-111111111111""#).unwrap();
    assert_eq!(clause_vf, clause_sub);
    assert_eq!(binds_vf.len(), binds_sub.len());
}

// ------------------------------------------------------------ liste blanche

#[test]
fn refuse_les_attributs_inconnus_user() {
    for input in [
        r#"foobar eq "x""#,
        r#"emails.foo eq "x""#,
        r#"emails eq "x""#,
        r#"name eq "x""#,
        r#"name.middle eq "x""#,
        r#"manager eq "11111111-1111-1111-1111-111111111111""#,
        r#"groups eq "x""#,
        r#"user_name eq "x""#,
        r#"email.value eq "x""#,
    ] {
        assert_invalid_user(input);
    }
}

#[test]
fn refuse_les_attributs_inconnus_group() {
    for input in [
        r#"userName eq "x""#,
        r#"emails.value eq "x""#,
        r#"members.foo eq "11111111-1111-1111-1111-111111111111""#,
        r#"members eq "x""#,
        r#"name.formatted eq "x""#,
        r#"active eq true"#,
    ] {
        assert_invalid_group(input);
    }
}

#[test]
fn refuse_les_valeurs_mal_typees() {
    // active / emails.primary : booléen attendu, pas de chaîne "true".
    assert_invalid_user(r#"active eq "true""#);
    assert_invalid_user(r#"active eq "false""#);
    assert_invalid_user("active co true");
    assert_invalid_user("active eq 1");
    assert_invalid_user("emails.primary eq \"true\"");

    // Chaînes : valeur chaîne attendue.
    assert_invalid_user("userName eq true");
    assert_invalid_user("userName eq 42");

    // id / groups.value / members.value / manager.value : eq uniquement,
    // UUID valide uniquement.
    assert_invalid_user(r#"id co "1111""#);
    assert_invalid_user(r#"id sw "1111""#);
    assert_invalid_user(r#"id eq "pas-un-uuid""#);
    assert_invalid_user("id eq 42");
    assert_invalid_user(r#"groups.value co "aaaa""#);
    assert_invalid_user(r#"groups.value eq "aaaa""#);
    assert_invalid_user(r#"manager.value eq "bob""#);
    assert_invalid_group(r#"members.value sw "1111""#);
    assert_invalid_group(r#"members.value eq "1111""#);

    // co/sw sur un booléen n'a pas de sens non plus.
    assert_invalid_group(r#"displayName co true"#);
}

#[test]
fn refuse_les_filtres_de_valeur_sur_attributs_non_multi_values() {
    assert_invalid_user(r#"name[formatted eq "x"]"#);
    assert_invalid_user(r#"userName[type eq "x"]"#);
    // Pas de filtre de valeur imbriqué dans un élément.
    assert_invalid_user(r#"emails[value[type eq "x"] eq "y"]"#);
    // Sous-attribut inconnu dans le scope de l'élément emails.
    assert_invalid_user(r#"emails[userName eq "x"]"#);
    assert_invalid_user(r#"emails[foo eq "x"]"#);
    assert_invalid_group(r#"members[foo eq "x"]"#);
}

#[test]
fn le_marqueur_value_path_nu_est_le_seul_chemin_vers_un_exists_nu() {
    // Un valuePath nu est Eq(path, Bool(true)) (voir filter::parser).
    // Toute autre combinaison value_filter + sans sous-attribut est
    // refusée : elle n'est pas produite par le parser.
    let path = AttrPath {
        attr: "emails".into(),
        sub_attr: None,
        value_filter: Some(Box::new(ScimFilter::Eq(
            AttrPath {
                attr: "type".into(),
                sub_attr: None,
                value_filter: None,
            },
            ScimValue::Str("work".into()),
        ))),
    };
    for f in [
        ScimFilter::Co(path.clone(), ScimValue::Str("x".into())),
        ScimFilter::Eq(path.clone(), ScimValue::Bool(false)),
        ScimFilter::Eq(path.clone(), ScimValue::Str("x".into())),
        ScimFilter::Sw(path, ScimValue::Bool(true)),
    ] {
        let mut binds = Vec::new();
        let r = compile_user_filter(&f, &mut binds);
        assert!(
            matches!(r, Err(DirectoryError::Invalid(_))),
            "attendu Invalid pour {:?}",
            f
        );
        assert!(binds.is_empty(), "aucun bind ne doit fuir en cas d'erreur");
    }
}

#[test]
fn and_or_compiles_avec_parentheses_explicites() {
    let (clause, _) =
        compile_user(r#"userName sw "a" or userName sw "b" and active eq false"#).unwrap();
    // Priorité and > or visible dans la clause : (a OR (b AND false)).
    assert_eq!(
        clause,
        concat!(
            "(lower(u.user_name) LIKE $1 ESCAPE '\\' OR ",
            "(lower(u.user_name) LIKE $2 ESCAPE '\\' AND u.active = $3))"
        )
    );
}
