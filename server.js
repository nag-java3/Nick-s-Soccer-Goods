const path = require("node:path");
const { randomBytes, scrypt } = require("node:crypto");
const { promisify } = require("node:util");
const express = require("express");
const { MongoClient } = require("mongodb");
const https = require("node:https");
const fs = require("node:fs");

const app = express();
const hashPassword = promisify(scrypt);
const productCategories = new Set([
    "Men's Clothing", "Women's Clothing", "Youth Clothing",
    "Footwear", "Equipment", "Accessories"
]);
const productUnits = new Set(["Piece", "Pair", "Set", "Dozen", "Box"]);

app.use(express.json({ limit: "16kb" }));

async function start() {
    const password = process.env.MONGO_PASSWORD;
    if (!password) {
        throw new Error("Set MONGO_PASSWORD before starting the server.");
    }

    const client = new MongoClient("mongodb://127.0.0.1:27017", {
        authSource: "admin",
        auth: { username: "team5", password },
        serverSelectionTimeoutMS: 5000
    });

    try {
        await client.connect();

        const db = client.db("team5DB");
        const products = db.collection("soccerProducts");
        const shipments = db.collection("shipments");
        const shoppers = db.collection("shoppers");

        await Promise.all([
            products.createIndex({ productId: 1 }, { unique: true }),
            shoppers.createIndex({ usernameKey: 1 }, { unique: true }),
            shoppers.createIndex({ email: 1 }, { unique: true })
        ]);

        app.get("/api/products", async (req, res) => {
            const { id } = req.query;
            const projection = { _id: 0 };

            if (id === undefined) {
                const catalog = await products
                    .find({}, { projection })
                    .sort({ productId: 1 })
                    .toArray();
                return res.json(catalog);
            }

            if (typeof id !== "string" || !id.trim()) {
                return res.status(400).json({ error: "Enter a product ID." });
            }

            const product = await products.findOne({ productId: id }, { projection });
            if (!product) {
                return res.status(404).json({ error: "No product found with that ID." });
            }

            return res.json(product);
        });

        app.post("/product", async (req, res) => {
            const data = req.body ?? {};
            const product = {
                productId: text(data.productId),
                productDesc: text(data.productDesc),
                productCategory: data.productCategory,
                productUOM: data.productUOM,
                productPrice: data.productPrice
            };
            const { productWeight } = data;
            const { id } = req.query;

            if (!product.productId || !product.productDesc ||
                !productCategories.has(product.productCategory) ||
                !productUnits.has(product.productUOM) ||
                !Number.isFinite(product.productPrice) ||
                product.productPrice <= 0 ||
                product.productPrice > 999999999 ||
                Number(product.productPrice.toFixed(2)) !== product.productPrice ||
                (productWeight !== undefined &&
                    (!Number.isFinite(productWeight) || productWeight < 0 ||
                        productWeight > 999999999)) ||
                (id !== undefined && (typeof id !== "string" || !id.trim()))) {
                return res.status(400).json({ error: "Enter valid product details." });
            }

            if (productWeight !== undefined) {
                product.productWeight = productWeight;
            }

            const result = await products.replaceOne(
                { productId: id ?? product.productId },
                product,
                { upsert: id === undefined }
            );

            if (!result.matchedCount && !result.upsertedCount) {
                return res.status(404).json({ error: "The original product could not be found." });
            }

            return res.status(result.upsertedCount ? 201 : 200).json(product);
        });

        app.delete("/api/products", async (req, res) => {
            const { id } = req.query;

            if (typeof id !== "string" || !id.trim()) {
                return res.status(400).json({ error: "Enter a product ID." });
            }

            const result = await products.deleteOne({ productId: id.trim() });
            if (result.deletedCount === 0) {
                return res.status(404).json({ error: "No product found with that ID." });
            }

            return res.json({ message: "Product deleted successfully." });
        });

        app.post("/api/shipping", async (req, res) => {
            const data = req.body ?? {};
            const shipment = {
                address: text(data.address),
                city: text(data.city),
                state: text(data.state),
                zip: text(data.zip),
                carrierName: data.carrierName,
                shippingMethod: data.shippingMethod
            };

            if (!shipment.address || !shipment.city || !shipment.state ||
                !/^\d{5}(-\d{4})?$/.test(shipment.zip) ||
                !["fedex", "ups", "dhl"].includes(shipment.carrierName) ||
                !["Overnight", "2nd Day", "Ground"].includes(shipment.shippingMethod)) {
                return res.status(400).json({ error: "Enter valid shipping details." });
            }

            const result = await shipments.insertOne({ ...shipment, createdAt: new Date() });
            return res.status(201).json({ id: result.insertedId, ...shipment });
        });

        app.post("/api/shoppers", async (req, res) => {
            const data = req.body ?? {};
            const username = text(data.username);
            const email = text(data.email).toLowerCase();
            const password = data.password;

            if (!username || username.length > 64 || email.length > 254 ||
                !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
                typeof password !== "string" || password.length < 8 ||
                password.length > 128) {
                return res.status(400).json({
                    error: "Enter a username, a valid email, and an 8–128 character password."
                });
            }

            const salt = randomBytes(16).toString("hex");
            const key = await hashPassword(password, salt, 64);
            const result = await shoppers.insertOne({
                username,
                usernameKey: username.toLowerCase(),
                email,
                passwordHash: `scrypt:${salt}:${key.toString("hex")}`,
                createdAt: new Date()
            });

            return res.status(201).json({ id: result.insertedId, username, email });
        });

        app.use(express.static(path.join(__dirname, "public")));

        app.use((error, req, res, next) => {
            if (error.code === 11000) {
                const message = req.path === "/api/shoppers"
                    ? "That username or email already exists."
                    : "That product ID already exists.";
                return res.status(409).json({ error: message });
            }

            if (error.status === 400 || error.status === 413) {
                return res.status(error.status).json({ error: "Invalid request body." });
            }

            console.error("Request failed:", error.name, error.code ?? "");
            return res.status(500).json({ error: "The server could not complete the request." });
        });

                const port = Number(process.env.PORT || 3005);

                const server = https.createServer({
                    key: fs.readFileSync("/data/ist256-fa26.key"),
                    cert: fs.readFileSync("/data/ist256-fa26.cert")
                }, app);

                await new Promise((resolve, reject) => {
                    server.once("error", reject);
                    server.listen(port, "0.0.0.0", resolve);
                });

                console.log(`Team 5 app running at https://ist256.up.ist.psu.edu:${port}`);
            } catch (error) {
                await client.close();
                throw error;
            }
        }

        function text(value) {
            return typeof value === "string" ? value.trim() : "";
        }

        start().catch((error) => {
            console.error("Startup failed:", error.message);
            process.exitCode = 1;
        });
