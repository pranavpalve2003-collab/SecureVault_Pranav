// Run against a mongos of a sharded cluster:  mongosh "mongodb://mongos:27017" scripts/shard-setup.js
// Every collection except `users` carries ownerId and is sharded on a hashed ownerId, so one
// user's files, ACLs, uploads, parts, links and audit events live together on one shard.
// Compound indexes in src/models/index.js all start with ownerId, so they are valid shard-key prefixes.
const dbName = 'securevault';
sh.enableSharding(dbName);
for (const coll of ['files', 'aclentries', 'uploads', 'uploadparts', 'sharelinks', 'auditevents']) {
  db.getSiblingDB(dbName).getCollection(coll).createIndex({ ownerId: 'hashed' });
  sh.shardCollection(`${dbName}.${coll}`, { ownerId: 'hashed' });
}
// `users` is small and read by _id/email; keep it unsharded (or shard on hashed _id if it grows).
//
// Known caveat: ShareLink.tokenHash and User.email unique indexes cannot be enforced across shards
// unless they include the shard key. Production options: keep `sharelinks` on a single shard or use a
// separate unsharded "directory" collection for token -> ownerId lookup.
