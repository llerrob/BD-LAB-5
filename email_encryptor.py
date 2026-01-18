import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import base64


def generate_key(email: str, key_str: str) -> bytes:
    data = (email + key_str).encode('utf-8')
    hashed = hashlib.sha256(data).digest()
    return hashed


def encrypt_message(key: bytes, message: str) -> str:
    cipher = AES.new(key, AES.MODE_CBC)
    ct_bytes = cipher.encrypt(pad(message.encode('utf-8'), AES.block_size))
    iv = base64.b64encode(cipher.iv).decode('utf-8')
    ct = base64.b64encode(ct_bytes).decode('utf-8')
    return f"{iv}:{ct}"


def decrypt_message(key: bytes, encrypted_data: str) -> str:
    iv_b64, ct_b64 = encrypted_data.split(':')
    iv = base64.b64decode(iv_b64)
    ct = base64.b64decode(ct_b64)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ct), AES.block_size).decode('utf-8')
    return pt


def read_file(filename: str) -> str:
    with open(filename, 'r', encoding='utf-8') as f:
        return f.read()


def write_file(filename: str, data: str):
    with open(filename, 'w', encoding='utf-8') as f:
        f.write(data)


def main():
    while True:
        print("1. Зашифрувати файл")
        print("2. Розшифрувати файл")
        print("3. Вийти")
        choice = input("Виберіть опцію: ")

        if choice == "1":
            email = input("Введіть email (частина персонального ключа): ")
            key_input = input("Введіть ключ: ")
            key = generate_key(email, key_input)
            filename = input("Введіть назву текстового файлу для шифрування: ")
            try:
                message = read_file(filename)
            except Exception as e:
                print(f"Помилка при читанні файлу: {e}")
                continue
            encrypted = encrypt_message(key, message)
            write_file(filename, encrypted)
            print(f"Файл '{filename}' успішно зашифровано.")

        elif choice == "2":
            email = input("Введіть email, який використовувався для шифрування: ")
            key_input = input("Введіть ключ, який використовувався для шифрування: ")
            key = generate_key(email, key_input)
            filename = input("Введіть назву текстового файлу з зашифрованим повідомленням: ")
            try:
                encrypted_data = read_file(filename).strip()
            except Exception as e:
                print(f"Помилка при читанні файлу: {e}")
                continue
            try:
                decrypted = decrypt_message(key, encrypted_data)
                write_file(filename, decrypted)
                print(f"Файл '{filename}' успішно розшифровано.")
            except Exception:
                print("Помилка: невірний ключ або некоректні дані.")

        elif choice == "3":
            break
        else:
            print("Невірний вибір.")


if __name__ == "__main__":
    main()
