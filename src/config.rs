use std::{fs, path::{Path, PathBuf}, sync::OnceLock};

#[derive(Debug)]
pub struct Config {
    pub discord_whitelist: Vec<u64>,
    pub thread_count: usize,
    pub listen_addr: String,
    pub redirect_addr: String,
    pub discord_client_id: String,
    pub discord_client_secret: String,
    pub session_cookie_name: String
}

impl Config {
    fn from_json(config_json: &str) -> Result<Self, ()> {

        let config = json::parse(config_json).map_err(|_| ())?;

        let discord_whitelist: Result<Vec<u64>, ()> = config["discord_whitelist"]
            .members()
            .map(|value| value.as_u64().ok_or(()))
            .collect();
        let discord_whitelist = discord_whitelist?;

        let ret = Self {
            discord_whitelist,
            thread_count: config["thread_count"].as_usize().ok_or(())?,
            listen_addr: config["listen_addr"].as_str().ok_or(())?.to_string(),
            redirect_addr: config["redirect_addr"].as_str().ok_or(())?.to_string(),
            discord_client_id: config["discord_client_id"].as_str().ok_or(())?.to_string(),
            discord_client_secret: config["discord_client_secret"].as_str().ok_or(())?.to_string(),
            session_cookie_name: config["session_cookie_name"].as_str().ok_or(())?.to_string()
        };

        Ok(ret)
    }
}

static GLOBAL_CONFIG: OnceLock<Config> = OnceLock::new();

pub fn init_config() {

    let mut config_filename: Option<PathBuf> = None;

    for arg in std::env::args() {
        let path = Path::new(&arg);

        if let Some(ext) = path.extension()
            && ext == "json" {
                config_filename = Some(path.into());
                break;
            }
    };

    let config_json = fs::read_to_string(config_filename.expect("No config file specified")).expect("Could not read config file");
    GLOBAL_CONFIG.set(Config::from_json(&config_json).expect("Failed to parse config")).unwrap();
}

pub fn get_config() -> &'static Config {
    GLOBAL_CONFIG.get().unwrap()
}
