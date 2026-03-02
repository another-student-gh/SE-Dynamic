// import crypto stuff
// import file stuff

// use rand::rngs::{StdRng, StdRng};
// use rand::rngs::{StdRng, SysRng};
use aes_gcm::{
    Aes256Gcm,
    Key, // Or `Aes128Gcm`
    Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng},
};
use getrandom::{SysRng, rand_core::TryRng};
use rand::seq::IndexedRandom;
// use ring::aead;
// use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::pbkdf2::derive;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashMap;
use std::num::NonZeroU32;
// use rand::{RngExt, SeedableRng};
//
const KEY_SIZE: usize = 32;

const NAMES: &[&str] = &["John", "George", "Mary", "Bob", "Hugo"];

const MIN_AGE: u8 = 20;
const MAX_AGE: u8 = 70;
const AGE_RANGE: u8 = MAX_AGE - MIN_AGE;

const MIN_SALARY: u32 = 20_000;
const MAX_SALARY: u32 = 60_000;
const SALARY_RANGE: u32 = MAX_SALARY - MIN_SALARY;

macro_rules! create_range_array {
    ($min:expr, $max:expr, $t:ty) => {{
        const LEN: usize = ($max - $min) as usize;
        let mut arr = [0 as $t; LEN];
        let mut i = 0;
        while i < LEN {
            arr[i] = $min + i as $t;
            i += 1;
        }
        arr
    }};
}

enum VecType {
    I32Vec(Vec<i32>),
    U32Vec(Vec<u32>),
    U8Vec(Vec<u8>),
    StrVec(Vec<&'static str>),
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
enum DbType {
    I32(i32),
    U32(u32),
    U8(u8),
    Str(&'static str),
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
struct InvertedIndexIndex {
    keyword: DbType,
    row_name: &'static str,
}

impl InvertedIndexIndex {
    fn to_str(&self) -> &'static str {
        self.keyword.to_str()
    }
}

impl DbType {
    fn to_str(&self) -> &'static str {
        if let DbType::Str(s) = self {
            return *s;
        } else {
            panic!("Not a string!");
        }
    }
    fn to_byte_vec(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            // THESE ARE PLACEHOLDERS:
            DbType::I32(v) => buf.extend_from_slice(&v.to_le_bytes()),
            DbType::U32(v) => buf.extend_from_slice(&v.to_le_bytes()),
            DbType::U8(v) => buf.push(*v),
            DbType::Str(v) => buf.extend_from_slice(v.as_bytes()),
        };
        buf
    }
}

const SALARIES: [u32; SALARY_RANGE as usize] = create_range_array!(MIN_SALARY, MAX_SALARY, u32);
const AGES: [u8; AGE_RANGE as usize] = create_range_array!(MIN_AGE, MAX_AGE, u8);

// const A: [i32; 5] = range_array::<1, 5>();

// const A: [i32; 5] = create_range_array!(1, 5, i32);
// const B: [u8; 3] = create_range_array!(10, 12, u8);

fn main() {
    let mut pattern: Vec<VecType> = Vec::new();
    // first entry of pattern is header values
    // pattern.push(VecType::StrVec(vec!["Age"]));
    pattern.push(VecType::StrVec(vec!["Salary", "Name", "Age"]));
    // pattern.push(VecType::U32Vec(SALARIES.to_vec()));
    pattern.push(VecType::StrVec(NAMES.to_vec()));
    pattern.push(VecType::StrVec(NAMES.to_vec()));
    pattern.push(VecType::StrVec(NAMES.to_vec()));
    // pattern.push(VecType::U8Vec(AGES.to_vec()));
    // pattern.push(VecType::U8Vec(AGES.to_vec()));
    // let pattern = new_pattern(NAMES.to_vec(), SALARIES.to_vec(), AGES.to_vec());
    let data = generate_synthetic_data(512, &pattern);
    let inverted_index = make_inverted_index(&data);

    let mut num_tuples = 0;
    let mut num_rows = 0;
    for (key, rows) in inverted_index.clone() {
        print!("\n {:?}:", key);
        num_rows = num_rows + 1;
        for row in rows {
            num_tuples = num_tuples + 1;
            print!("\n\t");
            for item in row {
                print!("{:?}\t", item);
            }
        }
        println!("");
    }
    //subtract number of types | add one for the OBOE caused by the label row
    num_rows = num_rows - pattern.len() + 1;
    println!(
        "number of tuples: {}\nnumber of rows: {}",
        num_tuples, num_rows
    );

    setup_db(inverted_index);
    // pretty print data set
    // for row in data {
    //     for item in row {
    //         print!("{:?}\t", item)
    //     }
    //     println!("");
    // }
}

fn setup_db(inverted_index: HashMap<InvertedIndexIndex, Vec<&Vec<DbType>>>) {
    // generate key with security parameter
    println!("{}", 1);
    let mut root_key = &mut (vec![0u8; KEY_SIZE])[..];
    let rng = SystemRandom::new();
    println!("{}", 2);
    rng.fill(&mut root_key).unwrap();
    SysRng.try_fill_bytes(&mut root_key).unwrap();

    for (keyword, index) in inverted_index {
        // generate a counter for the keyword
        let mut counter = 0;
        // generate two keys, one for storage, one for encryption

        /*
        Setup
        (st_c, L_0) <- Setup(k,D)
        1)  Initialize empty map T
        2)  Parse k as (k1, k2)
        3)  for each w in D do
        4)    Set counter c <- 0
        5)    for each id in D(w) do
        6)      key <- H(F(k1,w),c)
        7)      value <- RND.Enc(k2,w,id)
        8)      Store (key, value) to T; c++
        9)  Set L <- T
        10) store k to st_c
        return (st_c, L)
                */
    }

    println!("{}", 3);
    // for each keyword in the inverted index:
    for (keyword, index) in inverted_index {
        // initialize K1 and K2
        println!("{}", 4);
        let k1 = &mut (vec![0u8; KEY_SIZE])[..];
        println!("{}", 4.5);
        prf_gen(
            root_key,
            format!("{}{}", keyword.to_str(), "1").as_bytes(),
            k1,
        );
        println!("{}", 5);

        // setting its size to key length so that it can match the size
        let k2 = &mut (vec![0u8; KEY_SIZE])[..];
        prf_gen(
            root_key,
            format!("{}{}", keyword.to_str(), "2").as_bytes(),
            k2,
        );

        println!("{}", 6);

        // initialize counter
        let mut counter = 0;
        // id is just the tuple name
        for id in index {
            println!("{}", 7);
            let l = &mut (vec![0u8; KEY_SIZE])[..];
            prf_gen(k1, &mut (vec![counter; KEY_SIZE])[..], l);
            // https://docs.rs/aes-gcm/latest/aes_gcm/
            println!("{}", 8);

            // THIS IS A PLACEHOLDER:
            let key = Key::<Aes256Gcm>::from_slice(l);
            println!("{}", 9);

            let cipher = Aes256Gcm::new(&key);
            println!("{}", 10);
            let nonce = Aes256Gcm::generate_nonce(&mut OsRng); // 96-bits; unique per message
            println!("{}", 11);
            let ciphertext = cipher.encrypt(&nonce, keyword.to_str().as_ref());
            // let ciphertext = cipher.encrypt(&nonce, b"plaintext message".as_ref());
            let plaintext = cipher.decrypt(&nonce, ciphertext.clone().unwrap().as_ref());
            print!("encrypted: {:?}", ciphertext.unwrap());
            print!("decrypted: {:?}", String::from_utf8(plaintext.unwrap()));
        }
    }
    // apply the PRF to a counter, and apply that to the keyword w
    // encrypt the identifier
    // add label/ciphertext pair to a list L
    // build dictionary gamma from L
    // L should be sorted by label before loaded into dictionary to not leak info
    //
}

fn prf_gen(secret: &[u8], seed: &[u8], out: &mut [u8]) {
    // let out = &mut (vec![0u8; KEY_SIZE])[..];
    derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA512,
        NonZeroU32::new(6_000).expect("Not zero? What happened"),
        seed,
        secret,
        out,
    );
}

fn make_inverted_index(
    dataset: &Vec<Vec<DbType>>,
) -> HashMap<InvertedIndexIndex, Vec<&Vec<DbType>>> {
    let mut index: HashMap<InvertedIndexIndex, Vec<&Vec<DbType>>> = HashMap::new();
    let mut labels = Vec::new();
    for row in dataset {
        if labels.is_empty() {
            labels = row.to_vec();
            continue;
        }
        for (i, entry) in row.iter().enumerate() {
            // NOTE FOR FUTURE ME:
            // This can be removed to make the indexes not unique
            // That allows for the external documents/keywords case,
            // I think
            let dbkey = &InvertedIndexIndex {
                keyword: *entry,
                row_name: labels.get(i).unwrap().to_str(),
            };
            if !index.contains_key(dbkey) {
                let new_entry: Vec<&Vec<DbType>> = Vec::new();
                index.insert(*dbkey, new_entry);
            }
            // I hope the "&" makes it store a reference, though it doesn't matter
            // in the long run, it does make it take up less space when generating
            // I think
            index.entry(*dbkey).and_modify(|item| item.push(&row));
            // &mut index.entry(entry).push(&row);
        }
    }

    index
}

fn generate_synthetic_data(len: usize, pattern: &Vec<VecType>) -> Vec<Vec<DbType>> {
    let mut dataset: Vec<Vec<DbType>> = Vec::new();
    // add header item with labels for each entry
    if let VecType::StrVec(s) = pattern.get(0).unwrap() {
        let mut new_entry: Vec<DbType> = Vec::new();
        // add converted label to new entry
        for title in s {
            new_entry.push(DbType::Str(title));
        }
        dataset.push(new_entry);
    }
    // generating each entry in the dataset
    for _ in 1..len {
        let mut new_entry: Vec<DbType> = Vec::new();

        // add entry to new file
        // has to be using the match thing because of weird type stuff
        // I don't know how to deal with
        for (index, options) in pattern.into_iter().enumerate() {
            if index == 0 {
                // add titles as first entry in dataset
                continue;
            }
            // possible options for the current entry
            match options {
                VecType::I32Vec(v) => match v.choose(&mut rand::rng()) {
                    Some(i) => new_entry.push(DbType::I32(*i)),
                    None => panic!("Empty options!"),
                },
                VecType::U32Vec(v) => match v.choose(&mut rand::rng()) {
                    Some(i) => new_entry.push(DbType::U32(*i)),
                    None => panic!("Empty options!"),
                },
                VecType::U8Vec(v) => match v.choose(&mut rand::rng()) {
                    Some(i) => new_entry.push(DbType::U8(*i)),
                    None => panic!("Empty options!"),
                },
                VecType::StrVec(v) => match v.choose(&mut rand::rng()) {
                    Some(i) => new_entry.push(DbType::Str(*i)),
                    None => panic!("Empty options!"),
                },
            }
        }
        dataset.push(new_entry);
    }

    dataset
}
