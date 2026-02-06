# REST API Fuzzer - Supplementary Submission Files

These submission files serve as **evidence of implementation** during the anonymous review process. The full source code will be made available on github after review.


## File Structure

```
submission/
├── dependency_sequence_generation_modules/
│   └── scripts/
│       ├── campaign.py                                    # implements propery-guided fuzzing
│       └── dependency_extracting_sequence_generator.py    # implements dependency extractor module
├── dsl_fuzzing/
│   └── dsl_fuzzing_generator.py                          # implements proposed DSL
└── fuzzer_resources/
    └── security_properties.json                           # Security property definitions
```