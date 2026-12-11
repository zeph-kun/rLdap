//! P1 / P2 / R3 : verrouillage insensible à la casse, concurrence par
//! connexion et plafonds réseau. Aucune base requise : annuaire factice
//! pour le bind, source de recherche scriptée dont certains noms sont
//! lents (`slow`) ou paniquent (`panic`), et client LDAP brut pour maîtriser les `msgid` et le pipelining.

use futures::{SinkExt, StreamExt};
use ldap_scim_core::directory::{Directory, Page, PageReq};
use ldap_scim_core::error::DirectoryError;
use ldap_scim_core::memory::InMemoryDirectory;
use ldap_scim_core::model::{Group, User, UserInput};
use ldap_scim_ldap::{
    LdapConfig, LdapLimits, LdapMetrics, ScriptedSource, TlsConfig, serve, serve_scripted,
};
use ldap3_proto::LdapCodec;
use ldap3_proto::proto::{
    LdapBindCred, LdapBindRequest, LdapDerefAliases, LdapFilter, LdapMsg, LdapOp, LdapResultCode,
    LdapSearchRequest, LdapSearchScope,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::timeout;
use tokio_util::codec::Framed;
use uuid::Uuid;

const PEOPLE: &str = "ou=people,dc=example,dc=org";
const RO_DN: &str = "cn=readonly,dc=example,dc=org";
const RO_PW: &str = "ro-pw-session";
/// Large : ne mesure rien, évite seulement qu'un test bloqué ne pende.
const PATIENCE: Duration = Duration::from_secs(5);
/// Silence observé quand rien ne doit arriver.
const SILENCE: Duration = Duration::from_millis(200);

/// Annuaire factice pour le bind. La recherche vient de [`FakeDir::source`] :
/// `(uid=slow)` attend `gate`, `(uid=panic)` panique.
struct FakeDir {
    inner: InMemoryDirectory,
    user: User,
    gate: Arc<Notify>,
}

impl FakeDir {
    async fn new() -> Arc<Self> {
        let inner = InMemoryDirectory::new();
        let input = UserInput {
            user_name: "alice".into(),
            ..Default::default()
        };
        let user = inner.create_user(input).await.expect("utilisateur");
        Arc::new(FakeDir {
            inner,
            user,
            gate: Arc::new(Notify::new()),
        })
    }

    /// La source de recherche scriptée qui va avec cet annuaire.
    fn source(&self) -> ScriptedSource {
        ScriptedSource::new()
            .hold("slow", Arc::clone(&self.gate))
            .panic_on("panic")
    }
}

#[async_trait::async_trait]
impl Directory for FakeDir {
    async fn list_users(&self, page: PageReq) -> Result<Page<User>, DirectoryError> {
        self.inner.list_users(page).await
    }
    async fn get_user(&self, id: Uuid) -> Result<Option<User>, DirectoryError> {
        self.inner.get_user(id).await
    }
    async fn list_groups(&self, page: PageReq) -> Result<Page<Group>, DirectoryError> {
        self.inner.list_groups(page).await
    }
    async fn get_group(&self, id: Uuid) -> Result<Option<Group>, DirectoryError> {
        self.inner.get_group(id).await
    }
    async fn verify_bind(&self, _: &str, password: &str) -> Result<Option<User>, DirectoryError> {
        Ok((password == "bon").then(|| self.user.clone()))
    }
}

fn config() -> LdapConfig {
    LdapConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        readonly_password: RO_PW.into(),
        ..LdapConfig::default()
    }
}

async fn start(cfg: LdapConfig) -> (SocketAddr, Arc<FakeDir>) {
    let dir = FakeDir::new().await;
    let server = serve_scripted(dir.clone(), dir.source(), cfg)
        .await
        .expect("serveur LDAP");
    let addr = server.addr();
    // Comme `serve` : jamais arrêté de l'extérieur.
    std::mem::forget(server);
    (addr, dir)
}

/// La bibliothèque applique la règle du binaire : un plafond nul est refusé
/// au démarrage, plus lu comme « sans plafond ».
#[tokio::test]
async fn un_plafond_nul_refuse_le_demarrage() {
    for limits in [
        LdapLimits {
            max_connections: 0,
            ..LdapLimits::default()
        },
        LdapLimits {
            max_inflight: 0,
            ..LdapLimits::default()
        },
    ] {
        let dir = FakeDir::new().await;
        let cfg = LdapConfig { limits, ..config() };
        let err = match serve_scripted(dir.clone(), dir.source(), cfg).await {
            Ok(_) => panic!("un plafond nul doit refuser le démarrage"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}

struct Client(Framed<TcpStream, LdapCodec>);

impl Client {
    async fn connect(addr: SocketAddr) -> Self {
        let socket = TcpStream::connect(addr).await.expect("connexion");
        Client(Framed::new(socket, LdapCodec::new(None)))
    }

    async fn send(&mut self, msgid: i32, op: LdapOp) {
        let msg = LdapMsg {
            msgid,
            op,
            ctrl: vec![],
        };
        self.0.send(msg).await.expect("envoi");
    }

    async fn bind(&mut self, msgid: i32, dn: &str, password: &str) {
        let req = LdapBindRequest {
            dn: dn.into(),
            cred: LdapBindCred::Simple(password.into()),
        };
        self.send(msgid, LdapOp::BindRequest(req)).await;
    }

    async fn search(&mut self, msgid: i32, uid: &str, timelimit: i32) {
        let req = LdapSearchRequest {
            base: PEOPLE.into(),
            scope: LdapSearchScope::Subtree,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit,
            typesonly: false,
            filter: LdapFilter::Equality("uid".into(), uid.into()),
            attrs: vec![],
        };
        self.send(msgid, LdapOp::SearchRequest(req)).await;
    }

    /// Prochaine réponse : (msgid, code).
    async fn recv(&mut self) -> (i32, LdapResultCode) {
        let msg = timeout(PATIENCE, self.0.next())
            .await
            .expect("réponse attendue")
            .expect("connexion ouverte")
            .expect("réponse lisible");
        let code = match msg.op {
            LdapOp::BindResponse(r) => r.res.code,
            LdapOp::SearchResultDone(r) => r.code,
            LdapOp::ExtendedResponse(r) => r.res.code,
            other => panic!("réponse inattendue : {other:?}"),
        };
        (msg.msgid, code)
    }

    async fn silent(&mut self) {
        let got = timeout(SILENCE, self.0.next()).await;
        assert!(got.is_err(), "aucune réponse attendue : {got:?}");
    }

    async fn closed(&mut self) {
        let got = timeout(PATIENCE, self.0.next())
            .await
            .expect("fermeture attendue");
        assert!(matches!(got, None | Some(Err(_))), "ouverte : {got:?}");
    }

    async fn ready(addr: SocketAddr) -> Self {
        let mut c = Self::connect(addr).await;
        c.bind(1, RO_DN, RO_PW).await;
        assert_eq!(c.recv().await, (1, LdapResultCode::Success));
        c
    }
}

const OK: LdapResultCode = LdapResultCode::Success;

#[tokio::test]
async fn le_verrouillage_confond_les_variantes_de_casse() {
    let cfg = LdapConfig {
        limits: LdapLimits {
            bind_lockout_max: 3,
            ..LdapLimits::default()
        },
        ..config()
    };
    let (addr, _) = start(cfg).await;
    let mut c = Client::connect(addr).await;
    c.bind(1, &format!("uid=ALICE,{PEOPLE}"), "bon").await;
    assert_eq!(c.recv().await, (1, OK), "témoin avant verrouillage");
    for id in 2..5 {
        c.bind(id, &format!("uid=alice,{PEOPLE}"), "faux").await;
        assert_eq!(c.recv().await.1, LdapResultCode::InvalidCredentials);
    }
    for dn in [
        format!("uid=alice,{PEOPLE}"),
        format!("uid=Alice,{PEOPLE}"),
        "UID=ALICE, OU=People, DC=Example, DC=Org".to_string(),
    ] {
        c.bind(9, &dn, "bon").await;
        assert_eq!(c.recv().await.1, LdapResultCode::InvalidCredentials, "{dn}");
    }
}

#[tokio::test]
async fn une_operation_lente_ne_retarde_pas_une_rapide() {
    let (addr, dir) = start(config()).await;
    let mut c = Client::ready(addr).await;
    c.search(2, "slow", 0).await;
    c.search(3, "vite", 0).await;
    assert_eq!(c.recv().await, (3, OK));
    dir.gate.notify_one();
    assert_eq!(c.recv().await, (2, OK));
}

#[tokio::test]
async fn le_bind_attend_les_operations_en_vol_et_bloque_les_suivantes() {
    let (addr, dir) = start(config()).await;
    let mut c = Client::ready(addr).await;
    c.search(2, "slow", 0).await;
    c.bind(3, RO_DN, RO_PW).await;
    c.search(4, "vite", 0).await;
    c.silent().await;
    dir.gate.notify_one();
    assert_eq!(c.recv().await, (2, OK));
    assert_eq!(c.recv().await, (3, OK));
    assert_eq!(c.recv().await, (4, OK));
}

#[tokio::test]
async fn abandon_annule_l_operation_sans_reponse() {
    let (addr, dir) = start(config()).await;
    let mut c = Client::ready(addr).await;
    c.search(2, "slow", 0).await;
    c.send(3, LdapOp::AbandonRequest(2)).await;
    c.search(4, "vite", 0).await;
    assert_eq!(c.recv().await, (4, OK));
    dir.gate.notify_one();
    c.silent().await;
    // L'opération abandonnée ne retient plus la barrière du bind.
    c.bind(5, RO_DN, RO_PW).await;
    assert_eq!(c.recv().await, (5, OK));
}

#[tokio::test]
async fn au_plafond_d_operations_en_vol_la_session_cesse_de_lire() {
    let cfg = LdapConfig {
        limits: LdapLimits {
            max_inflight: 1,
            ..LdapLimits::default()
        },
        ..config()
    };
    let (addr, dir) = start(cfg).await;
    let mut c = Client::ready(addr).await;
    c.search(2, "slow", 0).await;
    c.search(3, "vite", 0).await;
    c.silent().await;
    dir.gate.notify_one();
    assert_eq!(c.recv().await, (2, OK));
    assert_eq!(c.recv().await, (3, OK));
}

#[tokio::test]
async fn la_limite_de_temps_est_la_plus_petite_des_deux() {
    // (limite serveur, limite client) : chacune coupe à son tour.
    for (server, client) in [(1, 0), (60, 1)] {
        let cfg = LdapConfig {
            limits: LdapLimits {
                max_search_secs: server,
                ..LdapLimits::default()
            },
            ..config()
        };
        let (addr, _) = start(cfg).await;
        let mut c = Client::ready(addr).await;
        c.search(2, "slow", client).await;
        assert_eq!(c.recv().await, (2, LdapResultCode::TimeLimitExceeded));
    }
}

#[tokio::test]
async fn une_operation_qui_panique_ferme_la_session() {
    let (addr, _) = start(config()).await;
    let mut c = Client::ready(addr).await;
    c.search(2, "panic", 0).await;
    c.closed().await;
}

#[tokio::test]
async fn inactivite_fermee_mais_pas_pendant_une_operation() {
    let cfg = LdapConfig {
        limits: LdapLimits {
            idle_timeout_secs: 1,
            ..LdapLimits::default()
        },
        ..config()
    };
    let (addr, dir) = start(cfg).await;
    let mut c = Client::ready(addr).await;
    c.search(2, "slow", 0).await;
    tokio::time::sleep(Duration::from_millis(2_300)).await;
    dir.gate.notify_one();
    assert_eq!(c.recv().await, (2, OK));
    c.closed().await;
}

#[tokio::test]
async fn au_dela_du_maximum_de_connexions_avis_busy() {
    let metrics = Arc::new(LdapMetrics::new());
    let cfg = LdapConfig {
        limits: LdapLimits {
            max_connections: 1,
            ..LdapLimits::default()
        },
        metrics: Some(metrics.clone()),
        ..config()
    };
    let (addr, _) = start(cfg).await;
    let first = Client::ready(addr).await;
    let mut refused = Client::connect(addr).await;
    assert_eq!(refused.recv().await, (0, LdapResultCode::Busy));
    refused.closed().await;
    let mut out = String::new();
    metrics.render_prometheus(&mut out);
    assert!(out.contains("ldap_connections_refused_total 1"), "{out}");

    // La place est rendue à la fermeture de la première connexion.
    drop(first);
    timeout(PATIENCE, async {
        loop {
            let mut c = Client::connect(addr).await;
            let got = timeout(SILENCE, c.0.next()).await;
            if got.is_err() {
                break; // pas d'avis busy : admise
            }
        }
    })
    .await
    .expect("place libérée");
}

#[tokio::test]
async fn un_handshake_tls_muet_est_coupe() {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let dir = std::env::temp_dir().join(format!("ldap_scim_r3-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, key.cert.pem()).unwrap();
    std::fs::write(&key_path, key.key_pair.serialize_pem()).unwrap();
    let cfg = LdapConfig {
        tls: Some(TlsConfig {
            cert_path: cert_path.to_str().unwrap().into(),
            key_path: key_path.to_str().unwrap().into(),
        }),
        limits: LdapLimits {
            tls_handshake_timeout_secs: 1,
            ..LdapLimits::default()
        },
        ..config()
    };
    let fake = FakeDir::new().await;
    let server = serve_scripted(fake.clone(), fake.source(), cfg)
        .await
        .expect("serveur LDAPS");
    let mut socket = TcpStream::connect(server.addr()).await.unwrap();
    let mut byte = [0u8; 1];
    let read = timeout(PATIENCE, socket.read(&mut byte))
        .await
        .expect("coupure attendue");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    std::fs::remove_dir_all(dir).ok();
}

/// Q5 : la vue LDAP sert ses recherches depuis l'index d'entrées. Un
/// annuaire qui n'en héberge pas (`observe` sans observateur) est refusé
/// au démarrage, avec un message qui nomme l'annuaire indexable.
#[tokio::test]
async fn un_annuaire_non_indexable_est_refuse_au_demarrage() {
    let err = match serve(Arc::new(InMemoryDirectory::new()), config()).await {
        Ok(_) => panic!("le démarrage aurait dû échouer"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        err.to_string().contains("annuaire indexable"),
        "message inattendu : {err}"
    );
}

#[tokio::test]
async fn les_histogrammes_de_latence_sont_exposes() {
    let metrics = Arc::new(LdapMetrics::new());
    let cfg = LdapConfig {
        metrics: Some(metrics.clone()),
        ..config()
    };
    let (addr, _) = start(cfg).await;
    let mut c = Client::ready(addr).await;
    c.search(2, "vite", 0).await;
    assert_eq!(c.recv().await, (2, OK));
    let mut out = String::new();
    metrics.render_prometheus(&mut out);
    for line in [
        "ldap_operation_duration_seconds_count{op=\"bind\"} 1",
        "ldap_operation_duration_seconds_count{op=\"search\"} 1",
        "ldap_connections_active 1",
        "ldap_operations_in_flight 0",
    ] {
        assert!(out.contains(line), "{line} absent de :\n{out}");
    }
}
