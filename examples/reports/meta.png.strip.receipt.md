# shutterproof strip receipt

- tool: shutterproof 1.0.0
- input: examples/fixtures/meta.png (1770 bytes)
- output: /home/z/my-project/shutterproof/examples/stripped/meta.stripped.png (133 bytes)
- container: PNG
- input sha256: 2058c51b8f7c6303e658a0dac74fa76caac1a4ba648525cd7ea33615150a5edf
- output sha256: 961acea88beb93a702c243da92dd5aab643390286668ba0e57b5bd3e3e8fcf41
- image data: IDAT payload byte-identical
- idat sha256 before: 6d6d9bc4aeac7193573f0c19d8e7ec469ec37b64b5d651c40bb61faf3c6bc7c8
- idat sha256 after: 6d6d9bc4aeac7193573f0c19d8e7ec469ec37b64b5d651c40bb61faf3c6bc7c8
- verdict before: CAUTION (risk 99/100, 29 findings)
- verdict after re-audit: CLEAR (risk 0/100, 0 findings)
- original file untouched: yes (write went to the output path only)

