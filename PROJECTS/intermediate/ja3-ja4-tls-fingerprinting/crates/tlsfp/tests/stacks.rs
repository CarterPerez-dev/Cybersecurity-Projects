// ©AngelaMos | 2026
// stacks.rs

//! The production and the development stack, as `just` and the compose files
//! set them up.
//!
//! The recipes run for real, in a copy of the files they need. Shell functions
//! stand in for docker, pnpm, and cargo and write down how they were called. The
//! PATH of the recipes holds a few basic tools and none of these three, so that
//! nothing can be built or started if a function is ever missing. On a machine
//! without just there is nothing to run, and these tests pass.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use common::{installed, project_file};
use tempfile::TempDir;

const COMPOSE_FILES: [&str; 3] = ["compose.yml", "dev.compose.yml", "cloudflared.compose.yml"];

const TOOLS: [&str; 9] = [
    "bash", "cp", "dirname", "env", "find", "git", "grep", "just", "mkdir",
];

/// Print every call, and every setting that reached docker in some other way
/// than through the env file it was told to read.
const STAND_INS: &str = r#"
docker() { echo "docker $*"; env | grep -E "^(APP_|VITE_|RUST_LOG|COMPOSE_|.*_PORT=)" || true; }
pnpm() { echo "pnpm $*"; }
"#;

const PRODUCTION: [&str; 13] = [
    "up",
    "start",
    "down",
    "stop",
    "build",
    "rebuild",
    "logs",
    "ps",
    "redeploy",
    "tunnel-up",
    "tunnel-start",
    "tunnel-down",
    "tunnel-logs",
];

const DEVELOPMENT: [&str; 8] = [
    "dev-up",
    "dev-start",
    "dev-down",
    "dev-stop",
    "dev-build",
    "dev-rebuild",
    "dev-logs",
    "dev-ps",
];

/// A fresh clone, as far as the stacks are concerned.
struct Clone {
    root: TempDir,
}

impl Clone {
    fn new() -> Option<Self> {
        if installed("just").is_none() {
            eprintln!("just is not installed, so there is no recipe to run");
            return None;
        }
        let clone = Self {
            root: TempDir::new().unwrap(),
        };
        for folder in ["scripts", "frontend"] {
            fs::create_dir(clone.path(folder)).unwrap();
        }
        let scripts = fs::read_dir(project_file("scripts")).unwrap();
        let scripts = scripts.map(|script| script.unwrap().file_name().into_string().unwrap());
        for name in ["justfile", ".env.example"]
            .into_iter()
            .chain(COMPOSE_FILES)
            .map(str::to_owned)
            .chain(scripts.map(|script| format!("scripts/{script}")))
        {
            fs::copy(project_file(&name), clone.path(&name)).unwrap();
        }
        fs::create_dir(clone.path("bin")).unwrap();
        for tool in TOOLS {
            if let Some(found) = installed(tool) {
                symlink(found, clone.path("bin").join(tool)).unwrap();
            }
        }
        clone.write("stand-ins.sh", STAND_INS);
        Some(clone)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.path(name), content).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path(name)).unwrap_or_default()
    }

    /// Runs a command that has to succeed and returns the lines it printed.
    fn run(&self, command: &str, arguments: &[&str]) -> Vec<String> {
        let output = Command::new(self.path("bin").join(command))
            .args(arguments)
            .current_dir(self.root.path())
            .stdin(Stdio::null())
            .env_clear()
            .env("PATH", self.path("bin"))
            .env("BASH_ENV", self.path("stand-ins.sh"))
            .output()
            .unwrap();
        let problem = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "{command} {arguments:?}: {problem}"
        );
        let printed = String::from_utf8(output.stdout).unwrap();
        printed.lines().map(str::to_owned).collect()
    }

    /// Runs a recipe and returns what the stand-ins were given.
    fn just(&self, recipe: &str) -> Vec<String> {
        self.run("just", &[recipe])
    }

    /// The settings of an env file, without the ones that are commented out.
    fn settings(&self, name: &str) -> BTreeMap<String, String> {
        let file = self.read(name);
        let lines: Vec<_> = file.lines().filter(|line| !line.starts_with('#')).collect();
        let settings: BTreeMap<_, _> = lines
            .iter()
            .filter_map(|line| line.split_once('='))
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        let named = lines.iter().filter(|line| line.contains('=')).count();
        assert_eq!(settings.len(), named, "{name} sets something twice: {file}");
        settings
    }
}

#[test]
fn every_recipe_works_in_a_fresh_clone() {
    for (recipes, settings) in [
        (&PRODUCTION[..], ".env"),
        (&DEVELOPMENT[..], ".env.development"),
    ] {
        for recipe in recipes {
            let Some(clone) = Clone::new() else { return };
            let calls = clone.just(recipe);
            assert!(!calls.is_empty(), "just {recipe} calls nobody");
            for call in calls {
                let expected = format!("docker compose --env-file {settings} ");
                assert!(call.starts_with(&expected), "just {recipe}: {call}");
            }
            assert!(clone.path(settings).is_file(), "just {recipe}");
        }
    }
}

#[test]
fn every_recipe_works_with_the_example_settings_copied_by_hand() {
    for recipe in PRODUCTION.iter().chain(&DEVELOPMENT).chain(&["info"]) {
        let Some(clone) = Clone::new() else { return };
        for file in [".env", ".env.development"] {
            fs::copy(clone.path(".env.example"), clone.path(file)).unwrap();
        }
        clone.just(recipe);
    }
}

#[test]
fn a_recipe_keeps_the_settings_that_are_there() {
    let Some(clone) = Clone::new() else { return };
    let settings = "CLOUDFLARE_TUNNEL_TOKEN=abc\n";
    clone.write(".env", settings);
    clone.just("up");
    assert_eq!(clone.read(".env"), settings);
}

/// Compose prefers a variable of the shell to the same one in an env file, so
/// a setting that just exports wins over the file named on the command line.
#[test]
fn production_takes_nothing_from_the_development_settings() {
    let Some(clone) = Clone::new() else { return };
    clone.write(
        ".env.development",
        "NGINX_HOST_PORT=1\nRUST_LOG=tlsfp=trace\nVITE_APP_TITLE=\"Dev\"\n",
    );
    for recipe in ["up", "down", "redeploy"] {
        let calls = clone.just(recipe);
        let leaked: Vec<_> = calls
            .iter()
            .filter(|line| !line.starts_with("docker "))
            .collect();
        assert!(leaked.is_empty(), "just {recipe}: {leaked:?}");
    }
}

/// just pastes whatever stands in {{braces}} into the line before the shell
/// reads it, and the shell would take these apart again, or run them.
#[test]
fn arguments_arrive_as_they_were_typed() {
    const TYPED: [&str; 4] = ["two  words", "a; echo b", "$HOME", "it's"];
    let Some(clone) = Clone::new() else { return };
    clone.write(
        "stand-ins.sh",
        r#"
docker() { printf '%s\n' "$@"; }
pnpm() { docker "$@"; }
cargo() { docker "$@"; }
"#,
    );
    let justfile = clone.read("justfile");
    let recipes: Vec<_> = justfile
        .lines()
        .filter_map(|line| line.split_once(" *"))
        .map(|(recipe, _)| recipe)
        .collect();
    assert!(recipes.contains(&"up"), "{recipes:?}");
    for recipe in recipes {
        let arrived = clone.run("just", &[&[recipe], &TYPED[..]].concat());
        assert!(
            arrived.ends_with(&TYPED.map(str::to_owned)),
            "just {recipe}: {arrived:?}"
        );
    }
}

/// The repository holds many projects, and some of them have tags.
#[test]
fn the_version_is_not_the_one_of_another_project() {
    let Some(clone) = Clone::new() else { return };
    let git = |arguments: &[&str]| {
        let who = ["-c", "user.name=a", "-c", "user.email=a@example.com"];
        clone.run("git", &[&who, arguments].concat());
    };
    git(&["init", "--quiet"]);
    git(&["commit", "--quiet", "--allow-empty", "--message", "one"]);
    git(&["tag", "another-project-v7.0.0"]);
    assert!(!clone.just("info").concat().contains("v7.0.0"));
    git(&["tag", "v0.1.0"]);
    let info = clone.just("info");
    assert!(info.contains(&"Version: v0.1.0".to_owned()), "{info:?}");
}

/// frontend/tsconfig.json has no files, only references, and tsc reads those
/// with -b and not without it.
#[test]
fn the_type_check_reads_the_frontend() {
    let Some(clone) = Clone::new() else { return };
    assert_eq!(clone.just("tsc"), ["pnpm typecheck"]);
    let package = fs::read_to_string(project_file("frontend/package.json")).unwrap();
    assert!(package.contains(r#""typecheck": "tsc -b""#), "{package}");
}

#[test]
fn both_stacks_get_ports_of_their_own() {
    for present in [&[][..], &[".env"], &[".env", ".env.development"]] {
        for recipe in ["init", "ports"] {
            let Some(clone) = Clone::new() else { return };
            for file in present {
                fs::copy(clone.path(".env.example"), clone.path(file)).unwrap();
            }
            clone.just(recipe);

            let (production, development) =
                (clone.settings(".env"), clone.settings(".env.development"));
            let ports: BTreeSet<u16> = [
                &production["NGINX_HOST_PORT"],
                &development["NGINX_HOST_PORT"],
                &development["FRONTEND_HOST_PORT"],
            ]
            .map(|port| port.parse().unwrap())
            .into();
            assert_eq!(ports.len(), 3, "{ports:?}");
            assert!(ports.iter().all(|port| (30_000..60_000).contains(port)));
            for file in COMPOSE_FILES.iter().chain(&[".env.example"]) {
                let original = fs::read_to_string(project_file(file)).unwrap();
                assert_eq!(clone.read(file), original, "just {recipe} changed {file}");
            }
        }
    }
}

#[test]
fn new_ports_leave_the_other_settings_alone() {
    let Some(clone) = Clone::new() else { return };
    clone.write(".env", "CLOUDFLARE_TUNNEL_TOKEN=a/b&c\nRUST_LOG=tlsfp=warn");
    clone.just("ports");
    clone.just("ports");
    let mut settings = clone.settings(".env");
    assert!(settings.remove("NGINX_HOST_PORT").is_some());
    let kept = [
        ("CLOUDFLARE_TUNNEL_TOKEN".into(), "a/b&c".into()),
        ("RUST_LOG".into(), "tlsfp=warn".into()),
    ];
    assert_eq!(settings, kept.into());
}

/// The values of a key of a compose file, wherever it stands.
fn values(file: &str, key: &str) -> Vec<String> {
    let compose = fs::read_to_string(project_file(file)).unwrap();
    let key = format!("{key}:");
    compose
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix(&key))
        .map(|value| value.trim().to_owned())
        .collect()
}

#[test]
fn every_service_starts_with_its_stack() {
    for file in COMPOSE_FILES {
        assert!(values(file, "profiles").is_empty(), "{file}");
    }
}

/// With a name from a setting, the same command acts on another stack as soon
/// as the setting changes.
#[test]
fn the_names_of_the_stacks_are_fixed_and_different() {
    let mut names = Vec::new();
    for file in COMPOSE_FILES {
        names.extend(values(file, "name"));
        names.extend(values(file, "container_name"));
    }
    assert!(names.iter().all(|name| !name.contains('$')), "{names:?}");
    let different: BTreeSet<_> = names.iter().collect();
    assert_eq!(different.len(), names.len(), "{names:?}");
}

/// Docker puts the name of the stack in front of those of its volumes, so with
/// another one it starts with an empty database.
#[test]
fn a_stack_finds_its_volumes_again() {
    assert_eq!(values("compose.yml", "name"), ["tlsfp"]);
    assert_eq!(values("dev.compose.yml", "name"), ["tlsfp-dev"]);
}

type Pairs = Vec<(String, String)>;

/// The entries of every list in a compose file, cut in two at this character.
fn entries(file: &str, separator: char) -> Pairs {
    let compose = fs::read_to_string(project_file(file)).unwrap();
    compose
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("- ")?.split_once(separator))
        .map(|(left, right)| (left.to_owned(), right.to_owned()))
        .collect()
}

/// What the development stack mounts, and where: files and folders of the
/// checkout first, then its volumes.
fn development_mounts() -> (Pairs, Pairs) {
    entries("dev.compose.yml", ':')
        .into_iter()
        .filter(|(_, inside)| inside.starts_with('/'))
        .partition(|(source, _)| source.starts_with('.'))
}

/// The containers of the development stack run as root, and nobody else could
/// change what they build in the checkout.
#[test]
fn what_the_development_stack_builds_goes_to_its_volumes() {
    let settings: BTreeMap<_, _> = entries("dev.compose.yml", '=').into_iter().collect();
    let (_, volumes) = development_mounts();
    for output in ["CARGO_TARGET_DIR", "npm_config_store_dir"] {
        let folder = &settings[output];
        let in_a_volume = volumes.iter().any(|(_, volume)| folder.starts_with(volume));
        assert!(in_a_volume, "{output}={folder}");
    }
}

/// Docker creates a mount point that is missing, and as root.
#[test]
fn a_volume_below_a_folder_of_the_checkout_finds_its_mount_point() {
    let (folders, volumes) = development_mounts();
    for recipe in ["dev-up", "dev-start"] {
        let Some(clone) = Clone::new() else { return };
        clone.write("stand-ins.sh", "docker() { find . -type d; }");
        let present = clone.just(recipe);
        for (folder, at) in &folders {
            for below in volumes
                .iter()
                .filter_map(|(_, inside)| inside.strip_prefix(at))
            {
                let mount_point = format!("{folder}{below}");
                assert!(present.contains(&mount_point), "{recipe}: {mount_point}");
            }
        }
    }
}

fn infra(file: &str) -> String {
    fs::read_to_string(project_file("infra").join(file)).unwrap()
}

/// cargo install ignores a lockfile and cargo build changes one that does not
/// fit, and then nobody has tested what ends up in the image.
#[test]
fn the_images_are_built_from_the_versions_in_a_lockfile() {
    for file in [
        "docker/tlsfp.prod.dockerfile",
        "docker/tlsfp.dev.dockerfile",
    ] {
        let dockerfile = infra(file);
        let builds: Vec<_> = dockerfile
            .lines()
            .filter(|line| line.contains("cargo build ") || line.contains("cargo install "))
            .collect();
        assert!(!builds.is_empty(), "{file}");
        for build in builds {
            assert!(build.contains(" --locked"), "{file}: {build}");
        }
    }
}

/// A location with a header of its own sends none of those of the server, unless
/// nginx merges them. Before 1.29.3 it could not, and does not start when told to.
#[test]
fn every_page_carries_the_security_headers() {
    let config = infra("nginx/prod.nginx");
    let (server, _) = config.split_once("location ").unwrap();
    assert!(server.contains("add_header X-Frame-Options"), "{server}");
    assert!(server.contains("add_header_inherit merge;"), "{server}");

    let dockerfile = infra("docker/vite.prod.dockerfile");
    let image = dockerfile
        .lines()
        .find_map(|line| line.strip_prefix("FROM nginx:"))
        .unwrap();
    let version: Vec<u32> = image
        .split(['.', '-'])
        .map_while(|part| part.parse().ok())
        .collect();
    assert!(version.as_slice() >= &[1, 29, 3], "{image}");
}

/// The dashboard has no login, and nginx lets private addresses name the visitor
/// they speak for.
#[test]
fn published_ports_are_only_open_to_this_machine() {
    for file in COMPOSE_FILES {
        let compose = fs::read_to_string(project_file(file)).unwrap();
        let published = compose.lines().filter(|line| line.contains("_PORT:-"));
        for line in published {
            assert!(line.contains(r#""127.0.0.1:$"#), "{file}: {line}");
        }
    }
}
