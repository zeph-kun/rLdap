// Les migrations sont embarquées par `sqlx::migrate!` : une migration
// ajoutée doit recompiler le support de test, pas seulement une migration
// modifiée.
fn main() {
    println!("cargo:rerun-if-changed=../../migrations");
}
