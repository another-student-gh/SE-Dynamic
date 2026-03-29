use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use execution_time::ExecutionTime;
use rand::seq::IndexedRandom;
// use std::thread;
// use std::time::Duration;

// use rand::seq::IndexedRandom;
use rand::{RngExt, distr::Alphanumeric};
use ring::digest::{Context, SHA256};
use ring::{
    hkdf,
    rand::{SecureRandom, SystemRandom},
};
use std::collections::HashMap;

const NAMES: &[&str] = &["John", "George", "Mary", "Bob", "Hugo"];

const MIN_AGE: u8 = 20;
const MAX_AGE: u8 = 70;

const MIN_SALARY: u32 = 20_000;
const MAX_SALARY: u32 = 60_000;

const KEY_LEN: usize = 32;
const DB_ROW_POINTER_LEN: usize = 32;
const DB_SIZE: usize = 8192;

fn main() {
    // TODO: Remove debug impl
    let db_create_timer = ExecutionTime::start();
    // let mut time_per;
    let scale_factor = 5;
    let benchmark_amount = DB_SIZE;
    let dummy_db = create_dummy_db(DB_SIZE);
    // println!("dummy_db: {:?}\n", dummy_db);
    // println!("{:?}", dummy_db.clone());
    let (db_row_map, inverted_index) = create_inverted_index(dummy_db);
    // println!("inverted_index: {:?}\n", inverted_index.clone());
    // println!("db_row_map: {:?}\n", db_row_map.clone());
    let (master_key, mut encrypted_database) = setup_db(db_row_map, inverted_index);
    let time_to_create_db = db_create_timer.get_elapsed_time();
    println!("It took {} to create the database", time_to_create_db);
    let mut cur_mask: Vec<usize> = (0..DB_SIZE).collect();

    let db_benchmark_timer = ExecutionTime::start();
    for i in 0..benchmark_amount {
        println!("=====\t{}", i);
        if i % scale_factor == 0 {
            // cur_mask.push(i / scale_factor);
        }
        let individual_wipe_timer = ExecutionTime::start();
        let keyword = DbKeyword::new("name", "Bob");
        let search_token = master_key.derive_token(keyword.clone());
        let tmpdb = encrypted_database.clone();
        let (crypted_db_rows, db_pointers, _) = tmpdb.query_start(search_token);
        let mut refreshed_keys = crypted_db_rows.clone();
        // println!("rows: {:?}", crypted_db_rows);
        CryptDbRow::refresh_keys(
            &mut refreshed_keys,
            master_key.data_encryption_key,
            keyword.clone(),
            cur_mask.clone(),
        );
        encrypted_database.query_finish(refreshed_keys, db_pointers.clone());
        let time_for_individual_wipe = individual_wipe_timer.get_elapsed_time();
        // time_per = time_per + individual_wipe_timer.get_duration();
        println!(
            "It took {} to clear one entry in the db",
            time_for_individual_wipe
        );
        let decryption_timer = ExecutionTime::start();
        let _ = CryptDbRow::decrypt_vec(
            crypted_db_rows,
            master_key.data_encryption_key,
            keyword.clone(),
        );
        let decryption_time = decryption_timer.get_elapsed_time();
        println!("It took {} to decrypt the query", decryption_time);
        // println!("db_rows: {:?}", decrypted_db_rows);
        // println!("db_pointers: {:?}", db_pointers.clone());
    }
    let total_time = db_benchmark_timer.get_elapsed_time();
    println!(
        "It took {} to benchmark",
        total_time,
        // time_per / benchmark_amount
    );
    // println!("query result: {:?}", db_query_result);
    // println!("encrypted_database: {:?}\n", encrypted_database);

    // println!("{:?}", encrypted_database);
}

#[derive(Debug, Clone, PartialEq)]
struct CryptDbRow {
    name: (Vec<u8>, [u8; 24]),
    age: (Vec<u8>, [u8; 24]),
    salary: (Vec<u8>, [u8; 24]),
    k4: (Vec<u8>, [u8; 24]),
    k3: (Vec<u8>, [u8; 24]),
}

impl CryptDbRow {
    fn decrypt_vec(
        encrypted_vec: Vec<CryptDbRow>,
        key: [u8; KEY_LEN],
        keyword: DbKeyword,
    ) -> Vec<DbRow> {
        // decrypt the whole vec
        let mut out = Vec::new();
        for row in encrypted_vec {
            // decrypt the row
            out.push(row.clone().decrypt(key, keyword.clone()));
        }
        out
    }
    fn decrypt(&self, key: [u8; KEY_LEN], keyword: DbKeyword) -> DbRow {
        let new_key_raw = derive_key_keyword(&key, keyword);
        let mut new_key = [0u8; KEY_LEN];
        new_key.copy_from_slice(&new_key_raw[..KEY_LEN]);
        // println!("decrypting: {:?}", self);

        let k3: [u8; KEY_LEN] = decrypt(&key, &self.k3.0, &self.k3.1)
            .expect("something went wrong with decrypting name")
            .try_into()
            .expect("something went wrong converting k3 to an array");
        if k3 != [0u8; KEY_LEN] {
            // k3 is empty, data is deleted
            let k4 = decrypt(&k3, &self.k4.0, &self.k4.1)
                .expect("something went wrong with decrypting name")
                .try_into()
                .expect("something went wrong converting k4 to an array");
            let name_raw = decrypt(&k4, &self.name.0, &self.name.1)
                .expect("something went wrong with decrypting name");
            let name = String::from_utf8(name_raw).unwrap();
            let age_raw = decrypt(&k4, &self.age.0, &self.age.1)
                .expect("something went wrong with decrypting age");
            let age = u8::from_le_bytes(
                age_raw
                    .as_slice()
                    .try_into()
                    .expect("Something went wrong with the sizing of age"),
            );
            let salary_raw = decrypt(&k4, &self.salary.0, &self.salary.1)
                .expect("something went wrong with decrypting salary");
            let salary = u32::from_le_bytes(
                salary_raw
                    .as_slice()
                    .try_into()
                    .expect("something went wrong with the sizing of salary"),
            );
            DbRow {
                name,
                age,
                salary,
                // k3: generate_random_key(),
                k3,
                k4,
            }
        } else {
            // println!("creating new db row");
            DbRow::new()
        }
        // println!("k4 on decrypt: {:?}", k4);
        // println!("k3 on decrypt: {:?}", k3);

        // println!("formatted age: {:?}", age);
    }
    fn refresh_keys(
        rows: &mut Vec<CryptDbRow>,
        key: [u8; KEY_LEN],
        keyword: DbKeyword,
        to_delete: Vec<usize>,
        // new_rows: &mut Vec<CryptDbRow>,
    ) {
        // CryptDbRow::refresh_keys(crypted_db_rows.clone(), keyword),
        // doing the identity for now
        // let mut new_rows = Vec::new();
        let mut index = 0;
        loop {
            if index >= rows.len() {
                break;
            }
            // for (index, row) in &mut rows.iter().enumerate() {
            let row = &mut rows[index];
            // decrypt k3, random regenerate, re-encrypt
            // also re-encrypt k4
            let new_key_raw = derive_key_keyword(&key, keyword.clone());
            let mut new_key = [0u8; KEY_LEN];
            new_key.copy_from_slice(&new_key_raw[..KEY_LEN]);
            // println!("decrypting: {:?}", self);

            let k3_decrypted: [u8; KEY_LEN] = decrypt(&key, &row.k3.0, &row.k3.1)
                .expect("something went wrong with decrypting name")
                .try_into()
                .expect("something went wrong converting k3 to an array");
            let k4_decrypted: [u8; KEY_LEN] = if k3_decrypted == [0u8; KEY_LEN] {
                [0u8; KEY_LEN]
            } else {
                decrypt(&k3_decrypted, &row.k4.0, &row.k4.1)
                    .expect("something went wrong with decrypting name")
                    .try_into()
                    .expect("something went wrong converting k4 to an array")
            };
            let new_k3 = generate_random_key();
            let is_deleted = (k3_decrypted == [0u8; KEY_LEN]) || to_delete.contains(&index);
            // println!(
            //     "Is deleted: {}, \ndecrypted: {:?}, \nto_delete: {:?}",
            //     is_deleted, k3_decrypted, to_delete
            // );
            // println!("Is deleted: {}", is_deleted);
            let k3 = encrypt(&key, &(if is_deleted { [0u8; KEY_LEN] } else { new_k3 }));
            let k4 = encrypt(&new_k3, &k4_decrypted);
            row.k3 = k3;
            row.k4 = k4;
            index = index + 1;
        }

        // new_rows
    }
}

#[derive(Debug, Clone)]
struct DbRow {
    name: String,
    age: u8,
    salary: u32,
    k4: [u8; KEY_LEN],
    k3: [u8; KEY_LEN],
}

impl DbRow {
    fn new() -> DbRow {
        DbRow {
            name: "".to_string(),
            age: 0,
            salary: 0,
            k4: generate_random_key(),
            k3: generate_random_key(),
        }
    }
    // Store in the following format:
    // K2 -> K3
    // K3 -> K4 (or 0)
    // K4 -> Data
    fn encrypt(&self, key: [u8; KEY_LEN], keyword: DbKeyword) -> CryptDbRow {
        // create a new encryption key for this specific element
        let new_key_raw = derive_key_keyword(&key, keyword);
        let mut new_key = [0u8; KEY_LEN];
        new_key.copy_from_slice(&new_key_raw[..KEY_LEN]);

        // let k3 = encrypt(&key, &self.k3);
        // check for deletions
        let new_k3 = if self.k3 == [0u8; KEY_LEN] {
            self.k3
        } else {
            generate_random_key()
        };
        // generate_random_key();
        let k3 = encrypt(&key, &new_k3);
        let k4 = encrypt(&new_k3, &self.k4);
        // println!("k4 on encrypt: {:?}", self.k4);
        // println!("k3 on encrypt: {:?}", self.k3);
        // println!("k3 on encrypt: {:?}", self.k3);

        let name = encrypt(&self.k4, &self.name.clone().as_bytes());

        let age = encrypt(&self.k4, &self.age.clone().to_le_bytes());

        let salary = encrypt(&self.k4, &self.salary.clone().to_le_bytes());

        CryptDbRow {
            // (Vec<u8>, [u8; 24])
            name,
            age,
            salary,
            k3,
            k4,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
struct DbKeyword {
    keyword: String,
    col: String,
    joined: String,
}

impl DbKeyword {
    fn new(col: &str, keyword: &str) -> DbKeyword {
        DbKeyword {
            keyword: keyword.to_string(),
            col: col.to_string(),
            joined: (col.to_string() + "_" + keyword),
        }
    }
    fn get_joined(self) -> String {
        self.joined
    }
}

#[derive(Debug, Hash, PartialEq, Eq, Clone)]
struct DbRowPointer {
    // this is essentially a UUID for each db row. It is random,
    // and changes if you re-encrypt
    id: String,
    // we are putting the encryption key into the pointer, instead of the
    // crypt db row, though we are keeping it encrypted
}

impl DbRowPointer {
    fn new() -> DbRowPointer {
        // add a new RANDOM row pointer
        let mut rng = rand::rng();
        DbRowPointer {
            id: (0..DB_ROW_POINTER_LEN)
                .map(|_| rng.sample(Alphanumeric) as char)
                .collect(),
        }
    }
    // fn new_blank() -> DbRowPointer {
    //     DbRowPointer { id: String::new() }
    // }
    // fn new_specific(id: String) -> DbRowPointer {
    //     DbRowPointer { id }
    // }
    // fn update(&mut self, new_id: String) {
    //     self.id = new_id;
    // }
    // fn as_string(self) -> String {
    //     self.id
    // }
}

// #[derive(Clone)]
#[derive(Debug)]
struct MasterKey {
    storage_key: [u8; KEY_LEN],
    data_encryption_key: [u8; KEY_LEN],
}
impl MasterKey {
    fn new() -> MasterKey {
        let storage_key = generate_random_key();
        let data_encryption_key = generate_random_key();
        MasterKey {
            storage_key,
            data_encryption_key,
        }
    }
    fn derive_token(&self, keyword: DbKeyword) -> [u8; KEY_LEN] {
        // if keyword.col.clone() == "name" {
        //     println!("self: {:?}\nkeyword: {:?}", self, keyword);
        // }
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"my-salt");
        // println!("salt: {:?}", salt);

        let prk = salt.extract(&self.storage_key);
        // println!("prk: {:?}", prk);

        let joined = keyword.clone().get_joined();
        // if keyword.col.clone() == "name" {
        //     println!("joined: {:?}", joined);
        // }
        let binding = [joined.as_bytes()];
        // if keyword.col.clone() == "name" {
        //     println!("binding: {:?}", binding);
        // }
        let okm = prk.expand(&binding, hkdf::HKDF_SHA256).unwrap();
        // if keyword.col.clone() == "name" {
        //     println!("okm: {:?}", okm);
        // }

        let mut derived = [0u8; KEY_LEN];
        okm.fill(&mut derived).unwrap();
        // if keyword.col.clone() == "name" {
        //     println!("derived: {:?}", derived);
        // }

        derived
    }
}

#[derive(Clone)]
struct DelEncryptedDatabase {
    static_db: StaticEncryptedDatabase,
}
impl DelEncryptedDatabase {
    fn new() -> DelEncryptedDatabase {
        let new_static_db = StaticEncryptedDatabase::new();
        DelEncryptedDatabase {
            static_db: new_static_db,
        }
    }
    fn add_inverted_index(
        &mut self,
        master_key: &MasterKey,
        inverted_index: HashMap<DbKeyword, Vec<DbRowPointer>>,
        db_row_map: HashMap<DbRowPointer, DbRow>,
    ) {
        //
        self.static_db
            .add_inverted_index(&master_key, inverted_index, db_row_map);
    }
    fn query_start(
        &self,
        token: [u8; KEY_LEN],
    ) -> (Vec<CryptDbRow>, Vec<&DbRowPointer>, Vec<Vec<u8>>) {
        // let local_db = self.static_db.clone();
        let (db_rows, row_pointers, db_keys) = self.static_db.query_for_pointers(token);
        (db_rows, row_pointers, db_keys)
        // let (encrypted_rows, row_pointers) = encrypted_database.query_for_pointers(search_token);
        // println!("response: {:?}", encrypted_rows);
        // let decrypted_rows = CryptDbRow::decrypt_vec(
        //     encrypted_rows.clone(),
        //     master_key.data_encryption_key,
        //     keyword,
        // );
    }
    fn query_finish(
        &mut self,
        db_rows: Vec<CryptDbRow>,
        row_pointers: Vec<&DbRowPointer>,
        // row_keys: Vec<Vec<u8>>,
    ) -> &mut DelEncryptedDatabase /* -> (Vec<CryptDbRow>, Vec<&DbRowPointer>) */ {
        // This finishes the query, making it update the db
        // row_keys determine which rows to re-encrypt
        // row_pointers are the new encrypted pointers
        for (index, row_pointer) in row_pointers.iter().enumerate() {
            // loop and update each entry
            // check if the entry is in the thing
            // self.static_db.row_map
            if self.static_db.row_map.contains_key(row_pointer)
            // then double check
            // && self.static_db.data.contains_pointer(db_rows[index])
            {
                // this could be replaced by a method in the static db
                self.static_db
                    .row_map
                    .insert((*row_pointer).clone(), db_rows[index].clone());
                // self.static_db.data;
            }
        }
        self
    }
    // database.add_inverted_index(&master_key, inverted_index, db_row_map);
}

#[derive(Debug, Clone)]
struct StaticEncryptedDatabase {
    // data is a vec of the encrypted key from token, and encrypted db row pointers
    // data: HashMap<Vec<u8>, (Vec<u8>, [u8; 24])>, // (([u8;32], [u8;32]), HashMap<Vec<u8>, (Vec<u8>, [u8;24])>)
    data: HashMap<Vec<u8>, DbRowPointer>,
    row_map: HashMap<DbRowPointer, CryptDbRow>,
}

impl StaticEncryptedDatabase {
    fn new() -> StaticEncryptedDatabase {
        // let mut encrypted_database = EncryptedDatabase::new();
        let data = HashMap::new();
        let row_map = HashMap::new();
        // self.storage_key = storage_key;
        // self.data_encryption_key = data_encryption_key;
        // self.data = data;
        StaticEncryptedDatabase { data, row_map }
    }

    fn add_inverted_index(
        &mut self,
        master_key: &MasterKey,
        inverted_index: HashMap<DbKeyword, Vec<DbRowPointer>>,
        row_map: HashMap<DbRowPointer, DbRow>,
    ) {
        // for each keyword in D:
        for (keyword, db_rows) in inverted_index {
            // let token = derive_token(&master_key.storage_key, keyword.as_str());
            let token = master_key.derive_token(keyword.clone());
            // println!("derived token from encrypted db: {:?}\n", token);
            // println!("{}", keyword);

            // set counter to 0
            // pregenerate PRF(k1,w)
            let mut counter = 0;
            for row_pointer in db_rows {
                // for each id of the same keyword
                // generate a value = RND.Enc(k2,w,id)

                let crypt_row = row_map
                    .get(&row_pointer)
                    .unwrap()
                    .encrypt(master_key.data_encryption_key, keyword.clone());
                // let value = encrypt(
                //     &master_key.data_encryption_key,
                //     [
                //         row_pointer.clone().as_string().as_bytes(),
                //         keyword.as_bytes(),
                //     ]
                //     .concat()
                //     .as_slice(),
                // );
                // generate a key = Hash(PRF(K1,w),c)
                let key = derive_key_counter(&token, counter);

                // (Vec<u8>, [u8; 24])
                // store (key,value) to T; c++
                self.data.insert(key, row_pointer.clone());
                self.row_map.insert(row_pointer, crypt_row);
                counter = counter + 1;
            }
        }
    }
    fn query_for_pointers(
        &self,
        token: [u8; KEY_LEN],
    ) -> (Vec<CryptDbRow>, Vec<&DbRowPointer>, Vec<Vec<u8>>) {
        let mut out = Vec::new();
        let mut out_pointers = Vec::new();
        let mut out_keys = Vec::new();
        let mut counter = 0;
        'counter_loop: loop {
            // TODO: make this detect when there are no more elements in the db entry

            let key = derive_key_counter(&token, counter);
            // println!("{:?}\n{:?}", key, self.data.get(&key));
            match self.data.get(&key) {
                Some(row_pointer) => {
                    // add it to the output
                    // get from row pointer erow_pointerpects a row pointer
                    //
                    match self.row_map.get(row_pointer) {
                        Some(db_row) => {
                            out.push(db_row.clone());
                            out_pointers.push(row_pointer);
                            out_keys.push(key);
                        }
                        None => {
                            // println!("breaking in innermost loop, counter: {}", counter);
                            break 'counter_loop;
                        }
                    }
                    // out.push(x);
                }
                None => {
                    // println!("breaking in outer loop, counter: {}", counter);
                    break 'counter_loop;
                } // break
            }
            counter = counter + 1;
            // out.push(self.data.get(&key));
        }
        (out, out_pointers, out_keys)
        // TODO:
        // find output thing
    }
    /* fn update_db(&mut self, new_rows: Vec<CryptDbRow>, row_pointers: Vec<&DbRowPointer>) {
        // this takes in an entry, and updates it to be a new one
        for (index, row_pointer) in row_pointers.iter().enumerate() {
            // check if the pointer is in the map
            if self.row_map.contains_key(row_pointer)
                // if it is, then check if there's a difference in the crypt db row
                && *self.row_map.get(&row_pointer)
                    .expect("Something went really wrong, since it couldn't find a row pointer it just found")
                    != new_rows[index]
            {
                // something has changed, let's change it
                self.row_map.insert((*row_pointer).clone(), new_rows[index].clone());
            }
            // do something
        }
    } */
    // fn get_from_row_pointer(&self, row_pointer: DbRowPointer) -> DbRow {
    //     // This should always be able to find it
    //     self.row_map.get(&row_pointer).unwrap().clone()
    // }
}

fn create_dummy_db(db_size: usize) -> Vec<DbRow> {
    let mut new_db: Vec<DbRow> = vec![];
    // let rng = SystemRandom::new();
    let mut rng = rand::rng();
    for _ in 0..db_size {
        let mut new_entry = DbRow::new();
        new_entry.name = NAMES.choose(&mut rand::rng()).unwrap().to_string();
        // new_entry.name = "Bob".to_string();
        new_entry.age = rng.random_range(MIN_AGE..MAX_AGE);
        new_entry.salary = rng.random_range(MIN_SALARY..MAX_SALARY);
        new_db.push(new_entry)
    }
    new_db
}

fn create_inverted_index(
    db: Vec<DbRow>,
) -> (
    HashMap<DbRowPointer, DbRow>,
    HashMap<DbKeyword, Vec<DbRowPointer>>,
) {
    let mut new_index: HashMap<DbKeyword, Vec<DbRowPointer>> = HashMap::new();
    let mut keyword_lookup = HashMap::new();
    for row in db {
        // generate a new row pointer
        let new_row_pointer = DbRowPointer::new();
        let keys = vec![
            DbKeyword::new("name", &row.name),
            DbKeyword::new("age", &row.age.to_string()),
            DbKeyword::new("salary", &row.salary.to_string()),
        ];
        // let keys = vec![
        //     ("name_".to_string() + &row.name),
        //     ("age_".to_string() + row.age.to_string().as_str()),
        //     ("salary_".to_string() + row.salary.to_string().as_str()),
        // ];
        for key in keys {
            // check if it's in the hash map, if not, insert, otherwise, make it so
            if new_index.contains_key(&key) {
                new_index
                    .get_mut(&key)
                    .unwrap()
                    .push(new_row_pointer.clone());
            } else {
                // we are cloning it, because this db is static, at least for now
                new_index.insert(key, vec![new_row_pointer.clone()]);
            }
        }
        keyword_lookup.insert(new_row_pointer, row);
    }
    print!("");
    (keyword_lookup, new_index)
}

/* fn setup_static_db(
    db_row_map: HashMap<DbRowPointer, DbRow>,
    inverted_index: HashMap<DbKeyword, Vec<DbRowPointer>>,
) -> (MasterKey, StaticEncryptedDatabase) {
    let mut encrypted_database = StaticEncryptedDatabase::new();
    let master_key = MasterKey::new();

    encrypted_database.add_inverted_index(&master_key, inverted_index, db_row_map);

    (master_key, encrypted_database)

    // return ((k1,k2), T)
} */

fn setup_db(
    db_row_map: HashMap<DbRowPointer, DbRow>,
    inverted_index: HashMap<DbKeyword, Vec<DbRowPointer>>,
) -> (MasterKey, DelEncryptedDatabase) {
    let master_key = MasterKey::new();
    let mut database = DelEncryptedDatabase::new();
    database.add_inverted_index(&master_key, inverted_index, db_row_map);
    (master_key, database)
}

fn generate_random_key() -> [u8; KEY_LEN] {
    let rng = SystemRandom::new();
    let mut key = [0u8; KEY_LEN];
    rng.fill(&mut key).unwrap();
    key
}

fn derive_key_counter(token: &[u8], counter: usize) -> Vec<u8> {
    // Create a new SHA-256 context
    let mut context = Context::new(&SHA256);

    // Feed the byte slice
    context.update(token);

    // Feed the string as bytes
    context.update(&counter.to_le_bytes());

    // Finalize the hash
    context.finish().as_ref().to_vec()
}

fn derive_key_keyword(token: &[u8], keyword: DbKeyword) -> Vec<u8> {
    // Create a new SHA-256 context
    let mut context = Context::new(&SHA256);

    // Feed the byte slice
    context.update(token);

    // Feed the string as bytes
    context.update(keyword.get_joined().as_bytes());

    // Finalize the hash
    context.finish().as_ref().to_vec()
}

// fn derive_key_old(master: &[u8], index: u64, keyword: &str) -> [u8; KEY_LEN] {
//     let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"my-salt");

//     let prk = salt.extract(master);

//     let index_bytes = index.to_le_bytes();

//     let binding = [&index_bytes, keyword.as_bytes()];
//     let okm = prk.expand(&binding, hkdf::HKDF_SHA256).unwrap();

//     let mut derived = [0u8; KEY_LEN];
//     okm.fill(&mut derived).unwrap();

//     derived
// }

fn encrypt(key: &[u8; KEY_LEN], plaintext: &[u8]) -> (Vec<u8>, [u8; 24]) {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));

    let rng = SystemRandom::new();
    let mut nonce = [0u8; 24];
    rng.fill(&mut nonce).unwrap();

    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext)
        .unwrap();

    (ciphertext, nonce)
}

fn decrypt(
    key: &[u8; KEY_LEN],
    ciphertext: &[u8],
    nonce: &[u8; 24],
) -> Result<Vec<u8>, chacha20poly1305::Error> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));

    cipher.decrypt(XNonce::from_slice(nonce), ciphertext)
}
