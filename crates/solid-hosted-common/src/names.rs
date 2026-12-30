//! Sensible, collision-resistant 3-word hyphenated public hostname generator for `grexie.dev`
//! (e.g. `fast-wired-panda.grexie.dev`).
//!
//! 256 × 256 × 256 = 16,777,216 unique combinations drawn via OS CSPRNG (`getrandom`).

use crate::TenantRegistry;

/// Default base domain for public Solid Hosted apps and stack services.
pub const DEFAULT_PUBLIC_APP_DOMAIN: &str = "grexie.dev";

/// Returns the configured base domain for public apps (defaults to `grexie.dev`).
pub fn public_app_base_domain() -> String {
    std::env::var("SOLID_PUBLIC_APP_DOMAIN")
        .ok()
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_PUBLIC_APP_DOMAIN.to_string())
}

/// 256 sensible adjectives (Word 1).
pub const WORDS_FIRST: [&str; 256] = [
    "agile", "alert", "amber", "ample", "apt", "arctic", "arid", "astute",
    "atomic", "august", "autumn", "avid", "azure", "balanced", "bold", "brave",
    "breezy", "bright", "brisk", "broad", "bronze", "bubbly", "buoyant", "calm",
    "candid", "capable", "careful", "casual", "celestial", "central", "ceramic", "charming",
    "cheerful", "chief", "chilly", "chipper", "chosen", "chrome", "citrus", "civic",
    "civil", "classic", "clean", "clear", "clever", "coastal", "cobalt", "compact",
    "cool", "copper", "coral", "cosmic", "cozy", "crafty", "crisp", "crystal",
    "curious", "current", "cyan", "dapper", "daring", "dawn", "decent", "deep",
    "deft", "deluxe", "dense", "devout", "direct", "distant", "diverse", "divine",
    "double", "dreamy", "driven", "dusk", "dynamic", "eager", "early", "earnest",
    "easy", "echo", "elastic", "electric", "elegant", "elite", "emerald", "eminent",
    "endless", "epic", "equal", "even", "exact", "express", "fabled", "fair",
    "faithful", "fancy", "fast", "fearless", "fervent", "festive", "fiery", "fine",
    "firm", "first", "fleet", "floral", "fluent", "focal", "fond", "formal",
    "frank", "free", "fresh", "friendly", "frosty", "full", "gallant", "gentle",
    "genuine", "gifted", "gilded", "glacial", "glad", "gleaming", "global", "glossy",
    "glowing", "golden", "good", "graceful", "grand", "great", "green", "grounded",
    "guided", "hale", "handy", "happy", "hardy", "harmonic", "hasty", "hearty",
    "heavy", "helpful", "heroic", "high", "honest", "hopeful", "humble", "hyper",
    "icy", "ideal", "immense", "indigo", "infinite", "initial", "inner", "instant",
    "intact", "intense", "intent", "ionic", "ivory", "jade", "jaunty", "jolly",
    "jovial", "joyful", "jumbo", "just", "keen", "kind", "kinetic", "kingly",
    "lasting", "lavish", "leading", "lean", "level", "light", "lilac", "limber",
    "linear", "lively", "local", "lofty", "logical", "loyal", "lucid", "lucky",
    "luminous", "lunar", "lush", "magic", "major", "maple", "marine", "mellow",
    "merry", "metric", "mighty", "mild", "mint", "mobile", "modern", "modest",
    "molten", "moral", "moving", "mutual", "mystic", "native", "natural", "navy",
    "neat", "neutral", "new", "nimble", "noble", "nordic", "normal", "notable",
    "novel", "numeric", "oaken", "oceanic", "olive", "onward", "open", "optimal",
    "orange", "orbital", "organic", "outer", "pacific", "pale", "pastel", "patient",
    "peaceful", "peppy", "perfect", "perky", "placid", "plain", "playful", "pleasant",
    "plucky", "plush", "poised", "polar", "polite", "popular", "potent", "precise",
];

/// 256 sensible descriptors / tech & nature modifiers (Word 2).
pub const WORDS_SECOND: [&str; 256] = [
    "active", "aerial", "alloy", "alpine", "analog", "anchored", "angled", "apex",
    "aqua", "arched", "armored", "ash", "astral", "atlas", "audio", "aurora",
    "auto", "axial", "banded", "basalt", "beamed", "beryl", "beta", "binary",
    "birch", "bladed", "blazing", "bonded", "boreal", "bound", "braided", "brass",
    "bridged", "brushed", "bundled", "cached", "calico", "canyon", "carbon", "carved",
    "cast", "cedar", "chained", "chalk", "channeled", "charged", "charted", "chiseled",
    "cinder", "circled", "clad", "clay", "clocked", "cloud", "coded", "coiled",
    "combed", "comet", "corded", "core", "cotton", "coupled", "crafted", "crater",
    "crested", "crimson", "crossed", "crowned", "cured", "curved", "cyber", "cycled",
    "cypress", "dappled", "data", "delta", "desert", "dialed", "digital", "docked",
    "domed", "dotted", "draped", "drifting", "dune", "dyed", "echoed", "edged",
    "ember", "encoded", "etched", "ether", "faceted", "faded", "feather", "felted",
    "fern", "fiber", "field", "flaked", "flamed", "flanked", "flared", "flint",
    "floating", "flow", "fluted", "flux", "foamed", "folded", "forest", "forged",
    "forked", "formed", "fossil", "framed", "fretted", "frosted", "fueled", "fused",
    "galaxy", "gamma", "garden", "garnet", "gated", "gauged", "geared", "geyser",
    "gilded", "glacier", "glass", "glazed", "gliding", "granite", "graph", "gravel",
    "grid", "grooved", "grove", "halcyon", "harbor", "hashed", "hazel", "heated",
    "helical", "helium", "hemlock", "hex", "highland", "hollow", "honed", "horizon",
    "hosted", "hybrid", "hydro", "indexed", "inlaid", "inland", "iron", "island",
    "jasper", "jet", "joined", "jungle", "kelp", "keyed", "kiln", "knitted",
    "lagoon", "laminar", "laser", "latched", "lattice", "laurel", "layered", "leaded",
    "leafy", "ledger", "lensed", "lichen", "lifted", "linked", "liquid", "lithic",
    "locked", "loomed", "looped", "lumen", "magma", "magnet", "marble", "marsh",
    "masked", "matrix", "meadow", "merged", "meshed", "metal", "meteor", "mica",
    "micro", "milled", "mineral", "mirror", "misty", "modular", "molded", "monsoon",
    "mossy", "mounted", "nebula", "nested", "nickel", "nimbus", "nitric", "nodal",
    "notched", "nova", "oak", "obsidian", "ochre", "omega", "onyx", "opal",
    "optic", "orbed", "orchid", "ore", "origin", "oxide", "ozone", "packed",
    "painted", "paired", "paneled", "paper", "parsed", "patched", "paved", "pebble",
    "pewter", "phased", "photon", "pinned", "pixel", "plaid", "planar", "plasma",
    "plated", "pleated", "plumed", "pocket", "pointed", "pollen", "porous", "wired",
];

/// 256 sensible nouns / animals / natural & craft objects (Word 3).
pub const WORDS_THIRD: [&str; 256] = [
    "acorn", "albatross", "alder", "alpaca", "anchor", "antelope", "anvil", "apple",
    "arch", "arrow", "aspen", "aster", "atlas", "badger", "bamboo", "banjo",
    "barge", "barley", "basin", "beacon", "beagle", "bear", "beaver", "beech",
    "beetle", "bell", "bison", "blade", "blossom", "bobcat", "boulder", "branch",
    "bridge", "brook", "brush", "buck", "buffalo", "cabin", "cactus", "cairn",
    "camel", "canary", "candle", "canoe", "canopy", "canyon", "cape", "cardinal",
    "caribou", "castle", "cedar", "chalet", "cheetah", "cherry", "chestnut", "chime",
    "citrus", "clam", "cliff", "clover", "cobra", "cockatoo", "comet", "compass",
    "condor", "conifer", "coral", "corgi", "cougar", "cove", "coyote", "crane",
    "creek", "crest", "cricket", "crow", "crown", "crystal", "cypress", "dahlia",
    "daisy", "dancer", "deer", "delta", "dingo", "dolphin", "dome", "donkey",
    "dove", "dragon", "drake", "drum", "duck", "dune", "eagle", "egret",
    "elk", "elm", "ember", "ermine", "falcon", "fawn", "feather", "fennel",
    "ferret", "fiddle", "fig", "finch", "fir", "firefly", "fjord", "flame",
    "flamingo", "flint", "flute", "forest", "forge", "fountain", "fox", "frog",
    "gannet", "garden", "gazelle", "gecko", "geode", "gibbon", "ginger", "giraffe",
    "glacier", "glade", "glider", "gopher", "granite", "grape", "grebe", "griffin",
    "grouse", "grove", "gull", "harbor", "hare", "harp", "hawk", "hazel",
    "heath", "hedgehog", "heron", "hickory", "hill", "hornet", "hound", "ibis",
    "iguana", "impala", "iris", "island", "ivy", "jackal", "jaguar", "jay",
    "juniper", "kestrel", "kettle", "kingfisher", "kite", "kiwi", "koala", "koi",
    "lagoon", "lantern", "larch", "lark", "laurel", "leaf", "lemur", "leopard",
    "lichen", "lighthouse", "lilac", "lily", "linden", "linnet", "lion", "lizard",
    "llama", "lobster", "lodge", "loon", "lotus", "lynx", "macaw", "magpie",
    "mallard", "mango", "mantis", "maple", "marble", "marlin", "marmot", "marten",
    "meadow", "meerkat", "melon", "merlin", "mesa", "mink", "minnow", "mockingbird",
    "monarch", "mongoose", "moose", "moth", "mountain", "mulberry", "narwhal", "nautilus",
    "nebula", "nectar", "newt", "nighthawk", "nutmeg", "oak", "oasis", "ocelot",
    "octopus", "olive", "opal", "orchid", "oriole", "osprey", "otter", "owl",
    "oyster", "palm", "panda", "panther", "papaya", "parrot", "partridge", "peacock",
    "pebble", "pelican", "penguin", "peony", "pepper", "perch", "petrel", "pheasant",
    "phoenix", "pika", "pine", "plover", "poplar", "porpoise", "puffin", "puma",
];

/// Generates a random 3-word hyphenated slug like `fast-wired-panda`.
pub fn generate_three_word_slug() -> String {
    let mut buf = [0u8; 3];
    let _ = getrandom::getrandom(&mut buf);
    format!(
        "{}-{}-{}",
        WORDS_FIRST[buf[0] as usize],
        WORDS_SECOND[buf[1] as usize],
        WORDS_THIRD[buf[2] as usize]
    )
}

/// Generates a random 3-word public hostname on `grexie.dev` (or `SOLID_PUBLIC_APP_DOMAIN`)
/// that does not collide with any domain currently registered in `registry` or `reserved`.
pub fn generate_unique_public_hostname(
    registry: &TenantRegistry,
    reserved: &std::collections::HashSet<String>,
) -> String {
    let base = public_app_base_domain();
    for _ in 0..128 {
        let slug = generate_three_word_slug();
        let candidate = format!("{slug}.{base}");
        if !reserved.contains(&candidate) && registry.resolve_domain(&candidate).is_none() {
            return candidate;
        }
    }
    // Extreme fallback with 2 extra random hex bytes (virtually unreachable with 16.7M space).
    let mut extra = [0u8; 2];
    let _ = getrandom::getrandom(&mut extra);
    format!(
        "{}-{:02x}{:02x}.{base}",
        generate_three_word_slug(),
        extra[0],
        extra[1]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn word_lists_are_256_unique_lowercase_dns_labels() {
        for (idx, list) in [WORDS_FIRST, WORDS_SECOND, WORDS_THIRD].iter().enumerate() {
            let mut set = HashSet::new();
            for w in list {
                assert!(
                    !w.is_empty() && w.chars().all(|c| c.is_ascii_lowercase()),
                    "word '{w}' in list {idx} must be lowercase ASCII letters"
                );
                assert!(
                    set.insert(*w),
                    "duplicate word '{w}' in list {idx}"
                );
            }
            assert_eq!(set.len(), 256);
        }
    }

    #[test]
    fn generates_three_word_grexie_dev_hostname() {
        let reg = TenantRegistry::new();
        let reserved = HashSet::new();
        let host = generate_unique_public_hostname(&reg, &reserved);
        assert!(host.ends_with(".grexie.dev"), "unexpected host: {host}");
        let sub = host.strip_suffix(".grexie.dev").unwrap();
        assert_eq!(sub.split('-').count(), 3);
    }
}
