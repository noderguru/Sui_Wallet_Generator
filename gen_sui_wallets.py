#!/usr/bin/env python3

import hashlib
import secrets
import base64
import json
import sys

try:
    from mnemonic import Mnemonic
    import nacl.signing
    import nacl.encoding
    import bech32
    from openpyxl import Workbook
    from openpyxl.styles import Font, Alignment, PatternFill
except ImportError as e:
    print(f"Error: Missing required library. Please install:")
    print("pip install mnemonic pynacl bech32 openpyxl")
    sys.exit(1)


class SuiWalletGenerator:
    
    ED25519_FLAG = 0x00
    SUI_PRIVATE_KEY_PREFIX = "suiprivkey"
    
    def __init__(self):
        self.mnemo = Mnemonic("english")
    
    def generate_mnemonic(self) -> str:
        return self.mnemo.generate(strength=128)
    
    def mnemonic_to_seed(self, mnemonic: str) -> bytes:
        seed = self.mnemo.to_seed(mnemonic, passphrase="")
        return seed[:32]
    
    def get_address_from_pubkey(self, pubkey_bytes: bytes, scheme_flag: int) -> str:
        data = bytes([scheme_flag]) + pubkey_bytes
        hash_obj = hashlib.blake2b(data, digest_size=32)
        address_bytes = hash_obj.digest()
        return "0x" + address_bytes.hex()
    
    def encode_suiprivkey(self, private_key_bytes: bytes) -> str:

        extended_key = bytes([self.ED25519_FLAG]) + private_key_bytes
        converted = bech32.convertbits(extended_key, 8, 5)
        if converted is None:
            raise ValueError("Failed to convert bits for Bech32 encoding")
        
        try:
            # New version bech32 (>= 2.0.0)
            encoded = bech32.bech32_encode(self.SUI_PRIVATE_KEY_PREFIX, converted, bech32.Encoding.BECH32)
        except AttributeError:
            # Old version bech32 (< 2.0.0)
            encoded = bech32.bech32_encode(self.SUI_PRIVATE_KEY_PREFIX, converted)
        
        return encoded
    
    def generate_wallet(self, mnemonic: str = None) -> dict:
        if mnemonic is None:
            mnemonic = self.generate_mnemonic()
        
        seed = self.mnemonic_to_seed(mnemonic)
        signing_key = nacl.signing.SigningKey(seed)
        verify_key = signing_key.verify_key
        
        private_key_bytes = bytes(signing_key)
        public_key_bytes = bytes(verify_key)
        address = self.get_address_from_pubkey(public_key_bytes, self.ED25519_FLAG)
        
        return {
            "mnemonic": mnemonic,
            "address": address,
            "scheme": "ed25519",
            "private_key": {
                "suiprivkey1": self.encode_suiprivkey(private_key_bytes),
                "hex": private_key_bytes.hex(),
                "hex_with_0x": "0x" + private_key_bytes.hex(),
                "base64": base64.b64encode(private_key_bytes).decode(),
            },
            "public_key": {
                "hex": public_key_bytes.hex(),
                "base64": base64.b64encode(public_key_bytes).decode()
            }
        }


def save_to_excel(wallets: list, filename: str = "sui_wallets.xlsx"):
    wb = Workbook()
    ws = wb.active
    ws.title = "Sui Wallets"
    
    header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
    header_font = Font(bold=True, color="FFFFFF", size=11)
    
    headers = ["#", "Address", "Mnemonic", "Private Key (suiprivkey1)", "Private Key (hex)", "Private Key (base64)"]
    for col_num, header in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col_num)
        cell.value = header
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center")
    
    for idx, wallet in enumerate(wallets, 1):
        ws.cell(row=idx+1, column=1, value=idx)
        ws.cell(row=idx+1, column=2, value=wallet["address"])
        ws.cell(row=idx+1, column=3, value=wallet["mnemonic"])
        ws.cell(row=idx+1, column=4, value=wallet["private_key"]["suiprivkey1"])
        ws.cell(row=idx+1, column=5, value=wallet["private_key"]["hex"])
        ws.cell(row=idx+1, column=6, value=wallet["private_key"]["base64"])
    
    ws.column_dimensions['A'].width = 5
    ws.column_dimensions['B'].width = 70
    ws.column_dimensions['C'].width = 50
    ws.column_dimensions['D'].width = 70
    ws.column_dimensions['E'].width = 70
    ws.column_dimensions['F'].width = 50
    
    wb.save(filename)


def main():

    print("=" * 70)
    print(" SUI WALLET GENERATOR")
    print("=" * 70)
    print()
    
    while True:
        try:
            num_str = input("How many wallets to generate? (default: 5): ").strip()
            num_wallets = int(num_str) if num_str else 5
            if num_wallets > 0:
                break
            print("Please enter a positive number!")
        except ValueError:
            print("Please enter a valid number!")
    
    print()
    print(f"Generating {num_wallets} wallets...")
    
    generator = SuiWalletGenerator()
    wallets = []
    
    for i in range(num_wallets):
        wallet = generator.generate_wallet()
        wallets.append(wallet)
        # Progress indicator
        if (i + 1) % 10 == 0 or (i + 1) == num_wallets:
            print(f"Progress: {i + 1}/{num_wallets} wallets generated")
    
    print()
    
    with open('sui_wallets.json', 'w', encoding='utf-8') as f:
        json.dump(wallets, f, indent=2, ensure_ascii=False)
    print(f"📄 JSON file saved: sui_wallets.json")
    
    env_content = []
    for i, wallet in enumerate(wallets, 1):
        env_content.append(f"PRIVATE_KEY_{i}={wallet['private_key']['suiprivkey1']}")
    
    with open('wallets.env', 'w', encoding='utf-8') as f:
        f.write("\n".join(env_content))
    print(f"📄 ENV file saved: wallets.env")
    
    save_to_excel(wallets)
    print(f"📊 Excel file saved: sui_wallets.xlsx")
    
    print(f"\n{'=' * 70}")
    print(f"✅ Generated {num_wallets} wallets successfully")
    print(f"{'=' * 70}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nCancelled by user.")
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
