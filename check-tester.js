
require("dotenv").config();
const { MongoClient } = require("mongodb");

async function main() {
  const client = new MongoClient(process.env.QUTON_CONNECT_MONGO_URI);
  await client.connect();

  const db = client.db();

  console.log("Database:", db.databaseName);
  console.log("Collections:", await db.listCollections().toArray().then(
    items => items.map(item => item.name)
  ));

  const users = db.collection("users");

  const testers = await users.find(
    {
      $or: [
        { username: /tester/i },
        { connectAddress: /tester/i }
      ]
    },
    {
      projection: {
        username: 1,
        connectAddress: 1,
        status: 1,
        phoneVerified: 1
      }
    }
  ).limit(20).toArray();

  console.log("Matching tester records:", testers);

  await client.close();
}

main().catch(console.error);
