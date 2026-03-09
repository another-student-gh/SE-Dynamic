const KEY_SIZE: i32 = 512;
const DB_SIZE: usize= 128;

const NAMES:[&str; 5] = ["alice","bob","charlie","dave","eve"];
use std::collections::HashMap;
use rand::prelude::IndexedRandom;

struct DbEntryType {
    name: String,
    salary: u32,
    age: u8,
    distro: String,
    
}

impl DbEntryType {
	fn new() -> DbEntryType {
	DbEntryType {
		name: "".to_string(),
		age: 0,
		distro: "".to_string(),
		salary: 0,
	}
    }
}
fn main() {
    // generate data
    let data = generate_data(DB_SIZE);
    // create inverted index, and data lookup
    // create db
    // query db
}

fn generate_data(data_size: usize) -> HashMap<String, Vec<DbEntryType>> {
	let mut rng = rand::rng();
    let mut db = HashMap::new();
    for i in 1..DB_SIZE {
        let mut newTuple = DbEntryType::new();
	newTuple.age = *(20..80).collect::<Vec<u8>>().choose(&mut rng).unwrap();
	newTuple.name = NAMES.choose(&mut rng).unwrap().to_string();
    }

    db
}

fn setup_db(index: HashMap<String, Vec<DbEntryType>>) -> HashMap<String, String> {
	// Basic steps to setup
	// generate counter
	// generate a storage key
	// generate an encryption key

	// for each keyword in D:
		// set counter to 0
		// pregenerate PRF(k1,w)
		// for each id of the same keyword
		// generate a key = Hash(PRF(K1,w),c)
		// generate a value = RND.Enc(k2,w,id)
		// store (key,value) to T; c++
	// return ((k1,k2), T)

