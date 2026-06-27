import socket

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization

HOST = "127.0.0.1"
PORT = 8080


def encrypt(msg, public_key):
    return public_key.encrypt(
        msg.encode("utf-8"),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def recv_exactly(sock, num_bytes):
    chunks = b""
    while len(chunks) < num_bytes:
        chunk = sock.recv(num_bytes - len(chunks))
        if not chunk:
            return None
        chunks += chunk
    return chunks


def recv_message(sock):
    header = recv_exactly(sock, 4)
    if header is None:
        return None
    length = int.from_bytes(header, "big")
    return recv_exactly(sock, length)


with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:#client
    client_socket.connect((HOST, PORT))
    print("connected")

    public_pem = recv_message(client_socket)
    public_key = serialization.load_pem_public_key(public_pem)
    print("received public key.\n")

    while True:
        message = input("enter message: ")

        if message.lower() == "exit":
            print("Closing connection.")
            break

        if not message:
            continue

        ciphertext = encrypt(message, public_key)#encrpt
        client_socket.sendall(len(ciphertext).to_bytes(4, "big") + ciphertext)#send
