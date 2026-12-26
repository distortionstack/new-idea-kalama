# Benign fixture requirements

These are evidence design notes, not build recipes or executable remediation instructions. Use existing offline fixtures whenever they satisfy the case. Toy components have no asserted CVE or patch outcome.

- **ENV-07**: Ordinary Python virtual environment with packaging distribution metadata. Evidence: Interpreter/environment identity; distribution metadata; install provenance; location; constraints
- **ENV-08**: Ordinary Node project with lodash-es and package manifest. Evidence: Node/npm identity; installed module metadata; actual location and ownership; module constraints
- **ENV-09**: Ordinary Ruby gem environment with rake metadata. Evidence: Ruby and gem environment identity; installed gem metadata; actual install location; constraints
- **ENV-10**: Ordinary PHP project with psr/log and Composer metadata; historical patched PHP images are not proof of this package. Evidence: PHP identity; vendor metadata; package ownership; runtime constraints; documented install mechanism
- **ENV-11**: Ordinary isolated Conda environment with numpy metadata. Evidence: Environment identity; conda metadata; channel/source provenance; build/platform constraints; consumer identity
- **ENV-12**: Ordinary Mamba environment with pyyaml metadata. Evidence: Manager identity; environment ownership; channel/build/platform metadata; architecture
- **ENV-13**: Benign local Java project with direct dependency on a toy component. Evidence: Manifest; resolved graph; component identity; source control; candidate compatibility evidence (later)
- **ENV-14**: Benign local Java project with dependency version declared via property. Evidence: Manifest/property chain; effective declaration; graph; exact owner; constraints
- **ENV-15**: Benign local Java projects with central dependency declaration. Evidence: BOM/catalog; imports; effective graph per consumer; compatibility constraints
- **ENV-16**: Benign local Java project with a toy transitive dependency. Evidence: Resolved graph including scoped parent/child identity; resolution source; component metadata
- **ENV-17**: Benign Node project with manifest and lockfile correspondence. Evidence: Manifest; lockfile; resolver identity; graph; component/lock correspondence; constraints
- **ENV-18**: Benign standalone toy library and consumer inventory. Evidence: Inventory; artifact metadata and identity; exact placement; consumer linkage; provenance
- **ENV-19**: Benign packaged toy application with archive metadata. Evidence: Outer archive inventory; manifest; application identity; placement; consumer and configuration constraints
- **ENV-20**: Benign toy application with embedded archive metadata. Evidence: Nested archive inventory; inner metadata; host relationship; actual load/consumer linkage
- **ENV-21**: Benign toy prebuilt distribution with provenance manifest. Evidence: Distribution manifest; component identity; source attribution; placement; binary platform; consumer constraints
- **ENV-22**: Benign toy library with relocation map and consumer identity. Evidence: Trusted component inventory; packaging/relocation map; host identity
- **ENV-23**: Existing Debian-family images are inventory-only leads. Prefer a maintained base for a benign parent/child fixture if needed. Do not infer lineage from image names. Evidence: Pinned parent/child identity evidence; layer/component lineage; verified FROM record; child source/context metadata
- **ENV-24**: Benign Python parent/child fixture with interpreter ownership evidence. Evidence: Parent/child identity; lineage; interpreter ownership; child requirements; FROM evidence
- **ENV-25**: Existing nginx entry is an inventory-only lead; preserve verified parent/child recipe and identity for benign fixture. Evidence: Lineage; parent service identity; child recipe/config; provenance; module constraints
- **ENV-26**: Benign custom parent/child fixture with toy organization bundle. Evidence: Parent/child recipe IDs; lineage; component origin; immutable input records; policy constraints
- **ENV-27**: Ordinary maintained zlib source provenance; prefer existing build metadata or benign source fixture. Evidence: Source identity/digest when prepared; recipe; toolchain metadata; install destination; ABI/consumer constraints
- **ENV-28**: Ordinary maintained libpng source provenance; prefer existing vendoring metadata or benign source fixture. Evidence: Vendor attribution; build manifest; host linkage; source provenance; compatibility constraints
- **ENV-29**: Preserve deliberately missing facts; do not enrich this boundary case beyond its intended scope. Evidence: Neutral inventory entry with scoped case/component ID; explicit missingness record
- **ENV-30**: Benign toy project with overlapping management declarations; record facts without selecting or labeling expected strategies. Evidence: Scoped manifest/graph; deployment identity and location; origin linkage; common controls allowing either route; independent compatibility evidence
