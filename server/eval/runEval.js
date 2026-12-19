import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateDetector } from "./evaluator.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_DATASET = path.join(__dirname, "datasets", "v1", "benchmark.json");

async function main() {
    const args = process.argv.slice(2);
    let datasetPath = DEFAULT_DATASET;
    let split = "all";
    let outPath = null;

    for (let i = 0; i < args.length; i++) {
        if (args[i] === "--dataset" && args[i + 1]) {
            datasetPath = path.resolve(args[++i]);
        } else if (args[i] === "--split" && args[i + 1]) {
            split = args[++i];
        } else if (args[i] === "--out" && args[i + 1]) {
            outPath = path.resolve(args[++i]);
        }
    }

    const raw = await fs.readFile(datasetPath, "utf8");
    const dataset = JSON.parse(raw);

    const report = await evaluateDetector({
        dataset,
        split
    });

    const json = JSON.stringify(report, null, 2);
    if (outPath) {
        await fs.writeFile(outPath, json, "utf8");
        console.log(`Evaluation report written to ${outPath}`);
    } else {
        console.log(json);
    }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
    main().catch((err) => {
        console.error("Evaluation failed:", err.message);
        process.exit(1);
    });
}
