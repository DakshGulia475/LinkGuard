import express from "express";
import authMiddleware from "../middleware/authMiddleware.js";
import { getScans, getScanById, deleteScan } from "../controllers/scanController.js";

const router = express.Router();

// All scan history endpoints require authentication
router.use(authMiddleware);

router.get("/", getScans);
router.get("/:id", getScanById);
router.delete("/:id", deleteScan);

export default router;
