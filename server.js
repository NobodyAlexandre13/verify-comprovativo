import express from "express";
import multer from "multer";
import cors from "cors";
import { createHash } from "crypto";
import { PDFParse } from "pdf-parse";

// ---------------- APP ----------------
const app = express();
const upload = multer();

// ---------------- MIDDLEWARE ----------------
app.use(cors());
app.use(express.json());

// ---------------- HELPERS ----------------

const clean = (v) =>
  v?.replace(/\s+/g, " ").trim();

const normalize = (v) =>
  v?.toLowerCase().replace(/\s+/g, " ").trim();

const normalizeIBAN = (v) =>
  v?.replace(/[\s.-]/g, "").toUpperCase();

// ---------------- NOVAS MEMÓRIAS (ANTI FRAUDE) ----------------
const usedTransactions = new Set();
const usedHashes = new Set();

// CONFIG
const CONFIG = {
  maxAgeMinutes: 30,
  commissionRate: 0.02,
  taxRate: 0.01,
};

// ---------------- NOVAS FUNÇÕES (ACRESCENTADAS) ----------------

// hash do ficheiro (anti duplicado)
const generateHash = (buffer) => {
  return createHash("sha256").update(buffer).digest("hex");
};

// extrair data do nome: comprovativo_YYYYMMDDHHMMSS.pdf
const extractDateFromFilename = (filename) => {
  const match = filename?.match(
    /comprovativo_(\d{8})_(\d{6})_(\d+)_signed/
  );

  if (!match) return null;

  const datePart = match[1]; // YYYYMMDD
  const timePart = match[2]; // HHMMSS

  const year = datePart.substring(0, 4);
  const month = datePart.substring(4, 6);
  const day = datePart.substring(6, 8);

  const hour = timePart.substring(0, 2);
  const minute = timePart.substring(2, 4);
  const second = timePart.substring(4, 6);

  return new Date(
    `${year}-${month}-${day}T${hour}:${minute}:${second}`
  );
};

// extrair hora do texto (se existir)
const extractTimeFromText = (text) => {
  const match = text.match(/Hora\s*([\d:]+)/);
  return match?.[1];
};

// ---------------- ROUTE ----------------

app.post("/verify", upload.single("file"), async (req, res) => {
  try {
    const file = req.file;

    const amount = parseFloat(
      String(req.body.amount).replace(",", ".")
    );

    const recipient = clean(req.body.recipient);
    const iban = clean(req.body.iban);

    if (!file) {
      return res.status(400).json({
        error: "PDF obrigatório",
      });
    }

    // ---------------- HASH CHECK ----------------
    const fileHash = generateHash(file.buffer);

    if (usedHashes.has(fileHash)) {
      return res.status(400).json({
        error: "Comprovativo duplicado (hash já usado)",
      });
    }

    // ---------------- PDF PARSE ----------------
    const pdfParser = new PDFParse({
      data: file.buffer,
      verbosity: 0,
    });

    const data = await pdfParser.getText();
    const text = data?.text || "";

    if (!text.trim()) {
      return res.status(400).json({
        error: "PDF sem texto ou não suportado (pode ser imagem)",
      });
    }

    // ---------------- EXTRACÇÃO ----------------

    const get = (r) => text.match(r)?.[1]?.trim();

    const parsedAmount = parseFloat(
      (get(/Montante\s*([\d.,]+)/) || "0")
        .replace(".", "")
        .replace(",", ".")
    );

    const parsedRecipient = clean(
      get(/Destinatário\s*(.*)/)
    );

    const parsedIBAN = clean(
      get(/IBAN\s*([A-Z0-9.]+)/)
    );

    const parsedTransactionId =
      get(/Transacção\s*(\d+)/) ||
      get(/Transação\s*(\d+)/);

    const parsedTime = extractTimeFromText(text);

    // ---------------- NOVA REGRA: FICHEIRO ----------------
    const fileDate = extractDateFromFilename(file.originalname);

    if (!fileDate) {
      return res.status(400).json({
        error: "Nome do ficheiro inválido (esperado comprovativo_YYYYMMDDHHMMSS)",
      });
    }

    const now = new Date();
    const diffMinutes = Math.abs(now - fileDate) / 60000;

    if (diffMinutes > CONFIG.maxAgeMinutes) {
      return res.status(400).json({
        error: "Comprovativo antigo não permitido",
      });
    }

    // ---------------- VALIDATION ----------------

    const errors = [];

    // montante
    if (Math.abs(parsedAmount - amount) > 0.01) {
      errors.push("Montante inválido");
    }

    // destinatário
    if (
      parsedRecipient &&
      normalize(parsedRecipient) !== normalize(recipient)
    ) {
      errors.push("Destinatário inválido");
    }

    // IBAN
    if (
      parsedIBAN &&
      normalizeIBAN(parsedIBAN) !== normalizeIBAN(iban)
    ) {
      errors.push("IBAN inválido");
    }

    // transação
    if (!parsedTransactionId) {
      errors.push("Transação inexistente");
    }

    // transação já usada
    if (usedTransactions.has(parsedTransactionId)) {
      errors.push("Transação já foi usada");
    }

    // ---------------- NOVA REGRA: COMISSÃO + IMPOSTO ----------------
    const commission = amount * CONFIG.commissionRate;
    const tax = amount * CONFIG.taxRate;
    const totalExpected = amount + commission + tax;

    if (Math.abs(parsedAmount - totalExpected) > 0.05) {
      errors.push("Comissão ou imposto inválidos");
    }

    // ---------------- NOVA REGRA: HORA APROXIMADA ----------------
    if (parsedTime) {
      const fileHour = fileDate.getHours();
      const fileMinute = fileDate.getMinutes();

      const [h, m] = parsedTime.split(":").map(Number);

      const diff =
        Math.abs((fileHour * 60 + fileMinute) - (h * 60 + m));

      if (diff > 10) {
        errors.push("Hora do comprovativo não corresponde");
      }
    }

    // ---------------- RESULT ----------------

    const valid = errors.length === 0;

    if (valid) {
      usedTransactions.add(parsedTransactionId);
      usedHashes.add(fileHash);
    }

    return res.json({
      valid,
      errors,
      debug: {
        parsedAmount,
        parsedRecipient,
        parsedIBAN,
        parsedTransactionId,
        fileDate,
        commission,
        tax,
        totalExpected,
      },
    });

  } catch (err) {
    return res.status(500).json({
      error: err.message,
    });
  }
});

// ---------------- START ----------------

app.listen(3000, () => {
  console.log("🚀 Server running on http://localhost:3000");
});