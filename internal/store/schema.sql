-- Versions are compared through sort_key, text whose byte order is semver
-- precedence, so plain operators, ORDER BY and indexes work on them.

-- What the project has locked.
CREATE TABLE package (
  id            INTEGER PRIMARY KEY,
  name          TEXT NOT NULL,
  version       TEXT NOT NULL,
  sort_key      TEXT NOT NULL,
  -- 0 for workspace members, path and git dependencies: someone edits their
  -- Cargo.toml by hand, so a chain ends there.
  from_crates_io INTEGER NOT NULL CHECK (from_crates_io IN (0, 1))
) STRICT;
CREATE INDEX package_name ON package (name, version);

CREATE TABLE dependency (
  parent_id INTEGER NOT NULL REFERENCES package (id),
  child_id  INTEGER NOT NULL REFERENCES package (id),
  PRIMARY KEY (parent_id, child_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX dependency_child ON dependency (child_id);

-- What is known to be vulnerable.
CREATE TABLE advisory (
  id      TEXT PRIMARY KEY,
  summary TEXT NOT NULL,
  kind    TEXT NOT NULL  -- 'vulnerability', or RustSec's 'unsound', 'unmaintained', 'notice'
) STRICT;

CREATE TABLE affected_range (
  advisory_id TEXT NOT NULL REFERENCES advisory (id),
  crate       TEXT NOT NULL,
  from_key    TEXT NOT NULL,
  fixed       TEXT,  -- NULL when no fixed version exists
  fixed_key   TEXT
) STRICT;
CREATE INDEX affected_range_crate ON affected_range (crate, advisory_id);

-- What crates.io offers, for the crates on a vulnerable chain only.
CREATE TABLE release (
  id           INTEGER PRIMARY KEY,
  crate        TEXT NOT NULL,
  version      TEXT NOT NULL,
  sort_key     TEXT NOT NULL,
  prerelease   INTEGER NOT NULL CHECK (prerelease IN (0, 1)),
  yanked       INTEGER NOT NULL CHECK (yanked IN (0, 1)),
  rust_version TEXT,  -- NULL when the release declares none
  rust_number  INTEGER,
  links        TEXT,  -- the native library it links, which only one package may
  UNIQUE (crate, version)
) STRICT;

CREATE TABLE release_dependency (
  release_id INTEGER NOT NULL REFERENCES release (id),
  key        TEXT NOT NULL,  -- the name in Cargo.toml; differs from crate when renamed
  crate      TEXT NOT NULL,
  req        TEXT NOT NULL,
  optional   INTEGER NOT NULL CHECK (optional IN (0, 1)),
  by_default INTEGER NOT NULL DEFAULT 0 CHECK (by_default IN (0, 1)),  -- optional, but on by default
  PRIMARY KEY (release_id, key, crate, req, optional)
) STRICT, WITHOUT ROWID;

-- The features of crate that a requirement asks for, as reqwest asks tower-http
-- for "follow-redirect". Only those that turn on an optional dependency matter.
CREATE TABLE requirement_feature (
  release_id INTEGER NOT NULL REFERENCES release (id),
  crate      TEXT NOT NULL,
  req        TEXT NOT NULL,
  feature    TEXT NOT NULL,
  PRIMARY KEY (release_id, crate, req, feature)
) STRICT, WITHOUT ROWID;

-- Which optional dependencies, by their name in Cargo.toml, turning on a
-- feature of a release turns on, directly or through other features.
CREATE TABLE release_feature (
  release_id INTEGER NOT NULL REFERENCES release (id),
  feature    TEXT NOT NULL,
  key        TEXT NOT NULL,
  PRIMARY KEY (release_id, feature, key)
) STRICT, WITHOUT ROWID;

-- The requirements of each release that would apply to one locked package. An
-- optional dependency applies when the locked release has it turned on, as the
-- lockfile shows: Cargo leaves out optional dependencies that no feature enables.
CREATE TABLE active_dependency (
  package_id INTEGER NOT NULL REFERENCES package (id),
  release_id INTEGER NOT NULL REFERENCES release (id),
  crate      TEXT NOT NULL,
  req        TEXT NOT NULL,
  PRIMARY KEY (package_id, release_id, crate, req)
) STRICT, WITHOUT ROWID;

-- The crates of every chain, as ChainCrates lists them. Only requirements on
-- these need to be known as active: the rest of release_dependency is read for
-- the few releases a fix moves to.
CREATE TABLE chain_crate (
  name TEXT PRIMARY KEY
) STRICT, WITHOUT ROWID;

-- What TierWatch saw when it built a crate on a real compiler.
CREATE TABLE build_check (
  crate       TEXT NOT NULL,
  version     TEXT NOT NULL,
  rust        TEXT NOT NULL,
  rust_number INTEGER NOT NULL,
  target      TEXT NOT NULL,
  passed      INTEGER NOT NULL CHECK (passed IN (0, 1))
) STRICT;
CREATE INDEX build_check_release ON build_check (crate, version);

-- Working tables for one vulnerable package and the advisories to fix together,
-- refilled for each.

-- The advisories a candidate has to avoid.
CREATE TABLE target (
  advisory_id TEXT PRIMARY KEY REFERENCES advisory (id)
) STRICT, WITHOUT ROWID;

-- The vulnerable package and every crates.io package that leads to it.
CREATE TABLE chain (
  package_id INTEGER PRIMARY KEY REFERENCES package (id),
  shortest   INTEGER NOT NULL,  -- steps to the vulnerable package
  longest    INTEGER NOT NULL,  -- processing order: children always come first
  done       INTEGER NOT NULL DEFAULT 0 CHECK (done IN (0, 1))
) STRICT;

-- Every locked package that is affected by a target advisory or leads to one.
-- The chain is the part of it that leads to the vulnerable package.
CREATE TABLE unsafe (
  package_id INTEGER PRIMARY KEY REFERENCES package (id)
) STRICT;

-- Releases that avoid the vulnerability, all the way down the chain.
CREATE TABLE candidate (
  id          INTEGER PRIMARY KEY,
  package_id  INTEGER NOT NULL REFERENCES package (id),
  release_id  INTEGER NOT NULL REFERENCES release (id),
  crate       TEXT NOT NULL,
  version     TEXT NOT NULL,
  sort_key    TEXT NOT NULL,
  older       INTEGER NOT NULL,  -- older than the locked version
  needs_rust  INTEGER NOT NULL,  -- highest compiler needed from here down
  undeclared  INTEGER NOT NULL,  -- 1 when some release on the way declares none
  current     INTEGER NOT NULL DEFAULT 1
) STRICT;
CREATE INDEX candidate_crate ON candidate (crate, current);

-- For each requirement met while processing a package, the best candidate.
CREATE TABLE pick (
  package_id   INTEGER NOT NULL REFERENCES package (id),
  crate        TEXT NOT NULL,
  req          TEXT NOT NULL,
  candidate_id INTEGER NOT NULL REFERENCES candidate (id),
  PRIMARY KEY (package_id, crate, req)
) STRICT, WITHOUT ROWID;

-- Servitor's hosts, in a database of their own for "cargo unblock hosts".
CREATE TABLE host (
  id     TEXT PRIMARY KEY,
  name   TEXT NOT NULL,
  health TEXT NOT NULL,
  mapped INTEGER NOT NULL CHECK (mapped IN (0, 1))  -- 1 when hosts.toml names its lockfile
) STRICT;

-- No foreign key: Servitor is read in several requests, so an incident can
-- belong to a host that was added after the hosts were read.
CREATE TABLE host_incident (
  host_id  TEXT NOT NULL,
  critical INTEGER NOT NULL CHECK (critical IN (0, 1))
) STRICT;

CREATE TABLE host_finding (
  host_id     TEXT NOT NULL REFERENCES host (id),
  advisory_id TEXT NOT NULL,
  kind        TEXT NOT NULL,
  crate       TEXT NOT NULL,
  version     TEXT NOT NULL,
  verdict     TEXT NOT NULL,
  PRIMARY KEY (host_id, advisory_id, crate, version, verdict)
) STRICT, WITHOUT ROWID;
