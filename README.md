# RSA Cryptography Implementation

## Project 3: Complete RSA Cryptography System

This project implements a complete RSA cryptography system in Python with all required algorithms.

## Features

- **Miller-Rabin Primality Test (MRT)**: Generates 512-bit prime numbers
- **Euclidean Algorithm (EA)**: Calculates Greatest Common Divisor
- **Extended Euclidean Algorithm (EEA)**: Finds modular inverses
- **Square-and-Multiply (powmod_sm)**: Efficient modular exponentiation
- **RSA Key Generation**: Complete key generation with all requirements
- **RSA Encryption**: Encrypts plaintext using public key
- **RSA Decryption**: Decrypts ciphertext using private key

## Requirements

- Python 3.6 or higher
- Standard library only (no external dependencies)

## Usage

Run the main program:

```bash
python3 rsa_cryptography.py
```

The program will:
1. Generate RSA keys (512-bit primes)
2. Encrypt a random plaintext
3. Decrypt the ciphertext
4. Verify the decryption matches the original
5. Run additional tests

## Files

- `rsa_cryptography.py`: Main implementation file
- `REPORT.md`: Detailed report with source code and output
- `README.md`: This file

## Implementation Details

All algorithms are implemented from scratch:
- Prime generation uses Miller-Rabin test with 40 iterations
- All modular operations use efficient algorithms
- Key generation follows RSA standard specifications

## Output

The program provides detailed output showing:
- Key generation steps
- Encryption process
- Decryption process
- Verification results
- Test results

