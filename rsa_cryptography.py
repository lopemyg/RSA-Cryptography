"""
RSA Cryptography Implementation
Project 3: RSA 
Agustin Lopez
CS 350: Cryptography
11-25-25
This program implements the RSA cryptography system. It includes the Miller-Rabin primality test, the Euclidean algorithm, the Extended Euclidean algorithm, and the square-and-multiply exponentiation algorithm. It also includes the RSA key generation, encryption, and decryption functions.
"""

import random
import secrets


def MRT(n, k=40):
    """
    Miller-Rabin Primality Test
    
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    

    r = 0
    d = n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
 
    for _ in range(k):
        a = random.randint(2, n - 2)
        x = powmod_sm(a, d, n)
        
        if x == 1 or x == n - 1:
            continue
        
        for _ in range(r - 1):
            x = powmod_sm(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    
    return True


def generate_prime(s=512):
    """
    Generate a prime number of s bits using Miller-Rabin Test
    
    """
    while True:

        lower_bound = 2**(s - 1)
        upper_bound = 2**s - 1
        candidate = secrets.randbelow(upper_bound - lower_bound + 1) + lower_bound
        

        if candidate % 2 == 0:
            candidate += 1
        

        if MRT(candidate):
            return candidate


def EA(a, b):
    """
    Euclidean Algorithm to evaluate GCD
    
    """
    while b != 0:
        a, b = b, a % b
    return abs(a)


def EEA(a, m):
    """
    Extended Euclidean Algorithm to find modular inverse

    """
    if EA(a, m) != 1:
        return None 
    

    old_r, r = a, m
    old_s, s = 1, 0
    
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    

    if old_s < 0:
        old_s += m
    
    return old_s


def powmod_sm(base, exponent, modulus):
    """
    Square and Multiply algorithm to evaluate exponentiation
    
    """
    if modulus == 1:
        return 0
    
    result = 1
    base = base % modulus
    
    while exponent > 0:
        if exponent % 2 == 1:
            result = (result * base) % modulus
        exponent = exponent >> 1
        base = (base * base) % modulus
    
    return result


def rsa_key_generation(s=512):
    """
    RSA Key Generation
    
    """
    print("Generating RSA keys...")
    print(f"Using {s}-bit primes...")
    
    
    print("\nStep a: Generating prime p...")
    p = generate_prime(s)
    print(f"p generated: {p.bit_length()} bits")
    
    print("Step a: Generating prime q...")
    q = generate_prime(s)
    while q == p:  
        q = generate_prime(s)
    print(f"q generated: {q.bit_length()} bits")
    

    n = p * q
    phi_n = (p - 1) * (q - 1)
    print(f"\nStep b: n = p * q = {n.bit_length()} bits")
    print(f"φ(n) = (p-1) * (q-1) = {phi_n.bit_length()} bits")
    
   
    print("\nStep c: Choosing public exponent e...")
    while True:
        e = random.randint(2, phi_n - 1)
        if EA(e, phi_n) == 1:
            break
    print(f"e chosen: {e}")
    print(f"Verified: gcd(e, φ(n)) = {EA(e, phi_n)}")

    print("\nStep d: Calculating private exponent d using EEA...")
    d = EEA(e, phi_n)
    print(f"d calculated: {d}")
    print(f"d bit length: {d.bit_length()} bits")
    print(f"n bit length: {n.bit_length()} bits")
    print(f"0.3 * n bit length: {int(0.3 * n.bit_length())} bits")
    
    if d.bit_length() < int(0.3 * n.bit_length()):
        print(f"WARNING: d bit length ({d.bit_length()}) is less than 0.3 * n bit length ({int(0.3 * n.bit_length())})")
    else:
        print(f"✓ d bit length ({d.bit_length()}) >= 0.3 * n bit length ({int(0.3 * n.bit_length())})")
    

    public_key = (n, e)
    private_key = (d,)
    
    print("\n" + "="*60)
    print("RSA Key Generation Complete!")
    print("="*60)
    print(f"Public Key (n, e):")
    print(f"  n = {n}")
    print(f"  e = {e}")
    print(f"\nPrivate Key (d):")
    print(f"  d = {d}")
    print("="*60)
    
    return public_key, private_key


def rsa_encryption(public_key, plaintext):
    """
    RSA Encryption

    """
    n, e = public_key
    
    if plaintext >= n:
        raise ValueError(f"Plaintext ({plaintext}) must be less than n ({n})")
    
    print(f"\nEncrypting plaintext: {plaintext}")
    print(f"Using public key: n={n}, e={e}")
    
    ciphertext = powmod_sm(plaintext, e, n)
    
    print(f"Ciphertext: {ciphertext}")
    
    return ciphertext


def rsa_decryption(private_key, public_key, ciphertext):
    """
    RSA Decryption
    
    """
    d = private_key[0]
    n = public_key[0]
    
    print(f"\nDecrypting ciphertext: {ciphertext}")
    print(f"Using private key: d={d}")
    print(f"Using modulus: n={n}")
    
    plaintext = powmod_sm(ciphertext, d, n)
    
    print(f"Decrypted plaintext: {plaintext}")
    
    return plaintext


def main():
    """
    Main function to demonstrate RSA cryptography
    """
    print("="*60)
    print("RSA Cryptography Implementation")
    print("Project 3: Complete RSA System")
    print("="*60)
    

    s = 512
    

    print("\n" + "="*60)
    print("I. RSA KEY GENERATION")
    print("="*60)
    public_key, private_key = rsa_key_generation(s)
    n, e = public_key
    d = private_key[0]
    

    print("\n" + "="*60)
    print("II. RSA ENCRYPTION")
    print("="*60)
    

    max_plaintext = min(n - 1, 2**256) 
    plaintext = random.randint(1, max_plaintext)
    
    ciphertext = rsa_encryption(public_key, plaintext)
    

    print("\n" + "="*60)
    print("III. RSA DECRYPTION")
    print("="*60)
    
    decrypted_plaintext = rsa_decryption(private_key, public_key, ciphertext)
    

    print("\n" + "="*60)
    print("VERIFICATION")
    print("="*60)
    print(f"Original plaintext:  {plaintext}")
    print(f"Decrypted plaintext: {decrypted_plaintext}")
    
    if plaintext == decrypted_plaintext:
        print("\n✓ SUCCESS: Decrypted plaintext matches original plaintext!")
    else:
        print("\n✗ ERROR: Decrypted plaintext does NOT match original plaintext!")
    
    print("="*60)
    

    print("\n" + "="*60)
    print("ADDITIONAL TEST: Multiple Plaintexts")
    print("="*60)
    test_count = 5
    success_count = 0
    
    for i in range(test_count):
        test_plaintext = random.randint(1, max_plaintext)
        test_ciphertext = rsa_encryption(public_key, test_plaintext)
        test_decrypted = rsa_decryption(private_key, public_key, test_ciphertext)
        
        if test_plaintext == test_decrypted:
            success_count += 1
            print(f"Test {i+1}: ✓ PASSED")
        else:
            print(f"Test {i+1}: ✗ FAILED")
    
    print(f"\nTest Results: {success_count}/{test_count} tests passed")
    print("="*60)


if __name__ == "__main__":
    main()

