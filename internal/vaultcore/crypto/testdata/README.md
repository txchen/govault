Synthetic interoperability vectors from Bitwarden sdk-internal
[a5379a25c137501629e3424de76a2c560473a8e3](https://github.com/bitwarden/sdk-internal/tree/a5379a25c137501629e3424de76a2c560473a8e3)
([upstream license](https://github.com/bitwarden/sdk-internal/blob/a5379a25c137501629e3424de76a2c560473a8e3/LICENSE)).

The account files select public test-vectors/users/v2-{pbkdf2,argon2id}-blob.json
and test-vectors/organizations/example-org.json, with independent intermediate
checkpoints and the encrypted state projected into the API shape.
blobs.json pairs TEST_VECTOR_*_CEK and TEST_VECTOR_*_ENVELOPE from
crates/bitwarden-vault/src/cipher/blob/v1.rs with independently decoded values
and SHA-256 digests. These are not production credentials.

The negative fixtures project the same revision’s test-vectors/users/v2-argon2id-pq.json
(user key and signed account state) and test-vectors/organizations/pq-members-org.json
(first member's organizationKeySealedToMember).
