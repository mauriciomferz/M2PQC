import fs from "node:fs";
import path from "node:path";
import {
  AlignmentType,
  BorderStyle,
  Document,
  Footer,
  Header,
  HeadingLevel,
  LevelFormat,
  Packer,
  Paragraph,
  ShadingType,
  Table,
  TableCell,
  TableRow,
  TextRun,
  WidthType,
} from "docx";

const outputPath = process.argv[2];
if (!outputPath) {
  throw new Error("Usage: node create-product-brief.js /absolute/path/output.docx");
}
fs.mkdirSync(path.dirname(outputPath), { recursive: true });

const T = String.raw;

// Palette: deep navy ink, restrained teal accent, off-white fills.
const ink = "14283C"; // deep navy
const slate = "45566A"; // secondary text
const teal = "0E7C7B"; // accent
const line = "C9D6DE"; // borders
const fill = "F1F6F8"; // light fill
const fillWarm = "F6F4EF"; // limitation box

const font = {
  ascii: "Arial",
  hAnsi: "Arial",
  cs: "Arial",
  eastAsia: "Microsoft YaHei",
};

const run = (text, options = {}) =>
  new TextRun({ text, font, size: 20, color: ink, ...options });

const para = (children, options = {}) =>
  new Paragraph({
    spacing: { after: 90, line: 260 },
    ...options,
    children: Array.isArray(children) ? children : [children],
  });

const sectionLabel = (text) =>
  para(run(text, { bold: true, size: 17, color: teal, characterSpacing: 40 }), {
    spacing: { before: 240, after: 90 },
  });

const bullet = (runs) =>
  para(runs, {
    numbering: { reference: "brief-bullets", level: 0 },
    spacing: { after: 50, line: 245 },
  });

const CONTENT_WIDTH = 9890; // A4 (11906 twips) minus 0.7in side margins (2 × 1008)

const cellBox = (children, width, options = {}) =>
  new TableCell({
    children,
    width: { size: width, type: WidthType.DXA },
    margins: { top: 140, bottom: 140, left: 160, right: 160 },
    ...options,
  });

// --- Discover / Prioritize / Qualify columns ------------------------------
const pillar = (title, body) =>
  cellBox(
    [
      para(run(title, { bold: true, size: 19, color: ink }), { spacing: { after: 40 } }),
      para(run(body, { size: 18, color: slate }), { spacing: { after: 0, line: 250 } }),
    ],
    Math.floor(CONTENT_WIDTH / 3),
    {
      shading: { type: ShadingType.CLEAR, fill },
      borders: {
        top: { style: BorderStyle.SINGLE, size: 12, color: teal },
        bottom: { style: BorderStyle.SINGLE, size: 2, color: line },
        left: { style: BorderStyle.SINGLE, size: 2, color: line },
        right: { style: BorderStyle.SINGLE, size: 2, color: line },
      },
    },
  );

// --- Metric strip ----------------------------------------------------------
const metric = (value, caption) =>
  cellBox(
    [
      para(run(value, { bold: true, size: 34, color: ink }), {
        alignment: AlignmentType.CENTER,
        spacing: { after: 15 },
      }),
      para(run(caption, { size: 15, color: slate }), {
        alignment: AlignmentType.CENTER,
        spacing: { after: 0, line: 220 },
      }),
    ],
    Math.floor(CONTENT_WIDTH / 5),
    { shading: { type: ShadingType.CLEAR, fill } },
  );

const doc = new Document({
  features: { updateFields: false },
  numbering: {
    config: [
      {
        reference: "brief-bullets",
        levels: [
          {
            level: 0,
            format: LevelFormat.BULLET,
            text: "•",
            alignment: AlignmentType.START,
            style: {
              paragraph: { indent: { left: 320, hanging: 180 } },
              run: { font, size: 17, color: slate },
            },
          },
        ],
      },
    ],
  },
  sections: [
    {
      properties: {
        page: {
          margin: {
            top: Math.round(1440 * 0.65),
            bottom: Math.round(1440 * 0.65),
            left: Math.round(1440 * 0.7),
            right: Math.round(1440 * 0.7),
          },
        },
      },
      headers: {
        default: new Header({
          children: [
            para(
              run(T`M2PQC · Quantum Safe Migration Toolkit`, {
                size: 15,
                color: slate,
                characterSpacing: 30,
              }),
              {
                alignment: AlignmentType.RIGHT,
                spacing: { after: 0 },
                border: { bottom: { style: BorderStyle.SINGLE, size: 4, color: line, space: 4 } },
              },
            ),
          ],
        }),
      },
      footers: {
        default: new Footer({
          children: [
            para(
              run(
                T`Local release v0.3.0 · Packaged, not published · Migration target: FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA · 2026-12-31`,
                { size: 14, color: slate },
              ),
              {
                alignment: AlignmentType.CENTER,
                spacing: { after: 0 },
                border: { top: { style: BorderStyle.SINGLE, size: 4, color: line, space: 4 } },
              },
            ),
          ],
        }),
      },
      children: [
        // Eyebrow + title
        para(run(T`M2PQC · PRODUCT BRIEF`, { bold: true, size: 16, color: teal, characterSpacing: 60 }), {
          spacing: { after: 50 },
        }),
        para(run(T`Migrate before quantum risk becomes incident response.`, {
          bold: true,
          size: 40,
          color: ink,
        }), { spacing: { after: 80, line: 330 } }),
        para(
          [
            run(T`M2PQC (Migrate to Post Quantum Cryptography) `, { bold: true, size: 20 }),
            run(
              T`is a toolkit you run on your own machine. It finds the cryptography that quantum computers will break in your code and configuration, plans the move to the NIST standards FIPS 203, FIPS 204 and FIPS 205, and proves the result with auditable evidence.`,
              { size: 20, color: slate },
            ),
          ],
          { spacing: { after: 60, line: 275 } },
        ),
        para(
          run(
            T`It is not a new algorithm and not a hosted service. It runs over your repositories and turns “we should migrate someday” into a concrete, testable work plan, with keys and data staying where you choose.`,
            { size: 19, color: slate, italics: true },
          ),
          { spacing: { after: 110, line: 270 } },
        ),

        // Three pillars
        new Table({
          width: { size: CONTENT_WIDTH, type: WidthType.DXA },
          columnWidths: [
            Math.floor(CONTENT_WIDTH / 3),
            Math.floor(CONTENT_WIDTH / 3),
            CONTENT_WIDTH - 2 * Math.floor(CONTENT_WIDTH / 3),
          ],
          rows: [
            new TableRow({
              children: [
                pillar(
                  T`DISCOVER`,
                  T`Scans source, configs, dependencies, keys and certificates for RSA, ECDSA, ECDH, DSA, the JWT RS, PS and ES algorithms, and other vulnerable usage.`,
                ),
                pillar(
                  T`PRIORITIZE`,
                  T`Ranks findings by quantum risk, confidentiality lifetime, service criticality and ownership, so the “harvest now, decrypt later” cases get fixed first.`,
                ),
                pillar(
                  T`QUALIFY`,
                  T`Runs ML-KEM, ML-DSA and SLH-DSA round trips through real crypto providers, with tamper rejection, fail closed tests and NIST known answer vectors, before anything touches production.`,
                ),
              ],
            }),
          ],
        }),

        // Validated today
        sectionLabel(T`VALIDATED TODAY: REPRODUCIBLE EVIDENCE, NOT CERTIFICATION`),
        new Table({
          width: { size: CONTENT_WIDTH, type: WidthType.DXA },
          columnWidths: Array.from({ length: 5 }, (_, i) =>
            i < 4 ? Math.floor(CONTENT_WIDTH / 5) : CONTENT_WIDTH - 4 * Math.floor(CONTENT_WIDTH / 5),
          ),
          rows: [
            new TableRow({
              children: [
                metric(T`153`, T`NIST ACVP known answer cases passing`),
                metric(T`8`, T`interoperability profiles verified`),
                metric(T`38`, T`Node regression tests green`),
                metric(T`16`, T`primitive operations tested both ways`),
                metric(T`14`, T`release checksums verified`),
              ],
            }),
          ],
        }),
        para(
          [
            run(T`Tested at real scale: `, { bold: true, size: 17, color: ink }),
            run(
              T`a 142 MiB scan report with 119,438 findings, distilled into 13,679 migration candidates and a ~12 MiB plan output with locked permissions.`,
              { size: 17, color: slate },
            ),
          ],
          { spacing: { before: 90, after: 70, line: 250 } },
        ),

        // Artifacts
        para(
          [
            run(T`What you get: `, { bold: true, size: 18, color: teal }),
            run(
              T`a redacted report.json · cbom.json (CycloneDX 1.6) · findings.sarif · remediation.md · a migration plan for ML-KEM, ML-DSA and SLH-DSA · qualification evidence you can hand to auditors.`,
              { size: 18, color: slate },
            ),
          ],
          { spacing: { after: 70, line: 255 } },
        ),

        // Built for
        para(
          [
            run(T`Built for: `, { bold: true, size: 18, color: teal }),
            run(
              T`security engineering teams, platform owners and CISO offices that must show boards and regulators a defensible PQC migration path. Deployable as SaaS, private cloud or on premises.`,
              { size: 18, color: slate },
            ),
          ],
          { spacing: { after: 60, line: 255 } },
        ),

        // What it is not
        new Table({
          width: { size: CONTENT_WIDTH, type: WidthType.DXA },
          columnWidths: [CONTENT_WIDTH],
          rows: [
            new TableRow({
              children: [
                cellBox(
                  [
                    para(run(T`WHAT M2PQC IS NOT`, { bold: true, size: 16, color: ink, characterSpacing: 40 }), {
                      spacing: { after: 50 },
                    }),
                    bullet([
                      run(T`Not a quantum computer, a new algorithm, or a “quantum proof switch.”`, { size: 17, color: slate }),
                    ]),
                    bullet([
                      run(T`Not CMVP or FIPS validation or certification. The evidence is reproducible, but production approval stays with your auditors.`, { size: 17, color: slate }),
                    ]),
                    bullet([
                      run(T`Not an HSM or KMS replacement: no key custody and no automatic key rotation.`, { size: 17, color: slate }),
                    ]),
                    bullet([
                      run(T`Not a runtime guarantee: static discovery does not prove reachability or full coverage, and live cloud and KMS connectors are not implemented.`, { size: 17, color: slate }),
                    ]),
                    bullet([
                      run(T`Not integrated public CA trust: the separate PKI automation package (PQC X.509, ACME, OCSP; 45 of 45 tests, all 15 PQC profiles) is qualified separately.`, { size: 17, color: slate }),
                    ]),
                  ],
                  CONTENT_WIDTH,
                  { shading: { type: ShadingType.CLEAR, fill: fillWarm } },
                ),
              ],
            }),
          ],
        }),

        // Positioning line
        para(
          [
            run(T`In one sentence:  `, { bold: true, size: 19, color: ink }),
            run(
              T`M2PQC finds the cryptography that quantum computers will break, ranks the work, plans approved replacements, proves the primitives work, and hands you the evidence.`,
              { size: 19, color: ink, italics: true },
            ),
          ],
          {
            spacing: { before: 180, after: 0, line: 270 },
            border: { left: { style: BorderStyle.SINGLE, size: 14, color: teal, space: 8 } },
          },
        ),
      ],
    },
  ],
});

const buffer = await Packer.toBuffer(doc);
fs.writeFileSync(outputPath, buffer);
