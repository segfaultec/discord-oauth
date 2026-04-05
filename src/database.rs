use std::time::SystemTime;

use bincode::config::Configuration;
use biscotti::Key;
use oauth2::{PkceCodeVerifier, RefreshToken};
use redb::{Database, ReadableDatabase, TableDefinition, Value};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{DiscordUserId, error::{self, MyError, MyErrorInternal}};

use error::MyResult;
use log::{trace};

#[derive(Debug)]
pub struct DbSerdeValue<T>(pub T);

#[derive(Debug)]
struct DbKeyValue(pub Key);

impl Value for DbKeyValue {
    type SelfType<'a>
        = Self
    where
        Self: 'a;

    type AsBytes<'a>
        = Vec<u8>
    where
        Self: 'a;

    fn fixed_width() -> Option<usize> {
        None
    }

    fn from_bytes<'a>(data: &'a [u8]) -> Self::SelfType<'a>
    where
        Self: 'a {
        Self(Key::from(data.to_vec()))
    }

    fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'b {
        value.0.master().to_vec()
    }

    fn type_name() -> redb::TypeName {
        redb::TypeName::new("Key")
    }
}

impl From<Key> for DbKeyValue {
    fn from(value: Key) -> Self {
        Self(value)
    }
}

impl From<DbKeyValue> for Key {
    fn from(val: DbKeyValue) -> Self {
        val.0
    }
}

impl<T> Value for DbSerdeValue<T>
where
    T: std::fmt::Debug + DeserializeOwned + Serialize,
{
    type SelfType<'a>
        = T
    where
        Self: 'a;

    type AsBytes<'a>
        = Vec<u8>
    where
        Self: 'a;

    fn fixed_width() -> Option<usize> {
        None
    }

    fn from_bytes<'a>(data: &'a [u8]) -> Self::SelfType<'a>
    where
        Self: 'a,
    {
        bincode::serde::decode_from_slice::<Self::SelfType<'a>, Configuration>(data, bincode::config::standard()).unwrap().0
    }

    fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'a,
        Self: 'b,
    {
        bincode::serde::encode_to_vec(value, bincode::config::standard()).unwrap()
    }

    fn type_name() -> redb::TypeName {
        redb::TypeName::new(&format!("DbSerdeValue<{}>", std::any::type_name::<T>()))
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FinishedAuthData {
    pub discord_id: DiscordUserId,
    pub auth_time: SystemTime,
    pub refresh_token: RefreshToken, // currently unused
    pub refresh_time: SystemTime // currently unused
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PendingAuthData {
    pub pkce_verifier: PkceCodeVerifier
}

const PENDING_AUTH_TABLE: TableDefinition<String, DbSerdeValue<PendingAuthData>> = TableDefinition::new("pending_auth_data");
const FINISHED_AUTH_TABLE: TableDefinition<u64, DbSerdeValue<FinishedAuthData>> = TableDefinition::new("finished_auth_data");
const SIGNING_KEY_TABLE: TableDefinition<String, DbKeyValue> = TableDefinition::new("signing_keys");

pub struct OAuthDatabase {
    db: Database
}

impl OAuthDatabase {
    pub fn create() -> MyResult<Self> {
        let db = Database::create("./discord-oauth.db").err_internal()?;

        trace!("Created db");

        Ok(Self { db })
    }

    pub fn push_pending_auth_data(&self, csrf_token: String, data: PendingAuthData) -> MyResult<()> {

        trace!("db: Push pending data csrf:{:?} data:{:?}", csrf_token, data);

        let write_txn = self.db.begin_write().err_internal()?;
        {
            let mut table = write_txn.open_table(PENDING_AUTH_TABLE).err_internal()?;
            table.insert(csrf_token, data).err_internal()?;
        }
        write_txn.commit().err_internal()?;

        Ok(())
    }

    pub fn pop_pending_auth_data(&self, csrf_token: String) -> MyResult<Option<PendingAuthData>> {
        let pending_data;

        trace!("db: Push pop data csrf:{:?}", csrf_token);
        
        let write_txn = self.db.begin_write().err_internal()?;
        {
            let mut table = write_txn.open_table(PENDING_AUTH_TABLE).err_internal()?;
            pending_data = table.remove(csrf_token).err_internal()?.map(|inner| inner.value());
        }
        write_txn.commit().err_internal()?;

        trace!("db: Push pop data data:{:?}", pending_data);

        Ok(pending_data)
    }

    pub fn get_finished_auth_data(&self, key: &DiscordUserId) -> MyResult<Option<FinishedAuthData>> {
        let pending_data;

        trace!("db: Get finished data");
        
        let read_txn = self.db.begin_read().err_internal()?;
        {
            let table = read_txn.open_table(FINISHED_AUTH_TABLE).err_internal()?;
            pending_data = table.get(key.0).err_internal()?.map(|inner| inner.value());
        }

        trace!("db: Get finished data data:{:?}", pending_data);

        Ok(pending_data)
    }

    pub fn set_finished_auth_data(&self, data: FinishedAuthData) -> MyResult<()> {

        trace!("db: Set finished data data:{:?}", data);

        let write_txn = self.db.begin_write().err_internal()?;
        {
            let mut table = write_txn.open_table(FINISHED_AUTH_TABLE).err_internal()?;
            table.insert(data.discord_id.0, data).err_internal()?;
        }
        write_txn.commit().err_internal()?;

        Ok(())
    }

    pub fn get_cookie_signing_key(&self) -> MyResult<Key> {

        const COOKIE_SIGNING_DB_KEY: &str = "cookie_signing";

        trace!("db: Get cookie signing key");

        let current_key;

        let read_txn = self.db.begin_read().err_internal()?;
        {
            current_key = match read_txn.open_table(SIGNING_KEY_TABLE) {
                Ok(table) => {
                    table.get(COOKIE_SIGNING_DB_KEY.to_owned()).err_internal()?.map(|key| key.value())
                },
                Err(err) => {
                    // Continue if the table doesn't exist yet, error on all else
                    match err {
                        redb::TableError::TableDoesNotExist(_) => None,
                        _ => { return Err(MyError::internal(err.to_string())) },
                    }
                }
            }
        }
        read_txn.close().err_internal()?;

        match current_key {
            Some(key) => {
                trace!("db: Returning saved cookie signing key");

                Ok(key.into())
            },
            None => {
                trace!("db: Generating new cookie signing key");

                let new_key = Key::try_generate().ok_or_else(|| MyError::internal("Failed to generate random key"))?;
                let write_txn = self.db.begin_write().err_internal()?;
                {
                    let mut table = write_txn.open_table(SIGNING_KEY_TABLE).err_internal()?;
                    table.insert(COOKIE_SIGNING_DB_KEY.to_string(), DbKeyValue::from(new_key.clone())).err_internal()?;
                }
                write_txn.commit().err_internal()?;

                trace!("db: Generating newly generated signing key");

                Ok(new_key)
            },
        }
    
    }
}