import socket

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

HOST = "127.0.0.1"
PORT = 8080


def decrypt(ciphertext, private_key):
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return plaintext.decode("utf-8")


def recv_exactly(conn, num_bytes):
    chunks = b""
    while len(chunks) < num_bytes:
        chunk = conn.recv(num_bytes - len(chunks))
        if not chunk:
            return None
        chunks += chunk
    return chunks


def recv_message(conn):
    header = recv_exactly(conn, 4)
    if header is None:
        return None
    length = int.from_bytes(header, "big")
    return recv_exactly(conn, length)


if __name__ == "__main__":
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)#private
    public_key = private_key.public_key()#create public from private

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:#tcp socket
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind((HOST, PORT))
        tcp.listen()#start
        print(f"listening on {HOST}:{PORT}")

        conn, addr = tcp.accept()
        with conn:
            print(f"connected: {addr}")

            conn.sendall(len(public_pem).to_bytes(4, "big") + public_pem)
            #sends public key
            while True:
                ciphertext = recv_message(conn)#load msg
                if ciphertext is None:
                    print("Client disconnected.")
                    break
                print(f"Received message from client: {decrypt(ciphertext, private_key)}")#print decrpyt
