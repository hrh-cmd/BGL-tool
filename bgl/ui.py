"""Flet user interface for the BGL tool."""

import json

import flet as ft

from bgl.crypto import DecryptionError
from bgl.link import DEFAULT_PAYLOAD, ValidationError, create_link, decrypt_payload

PANEL_PADDING = ft.Padding.only(right=40, top=10, bottom=10)


def _bold_field(label: str, **kwargs) -> ft.TextField:
    return ft.TextField(label=label, label_style=ft.TextStyle(weight=ft.FontWeight.BOLD), **kwargs)


def main(page: ft.Page) -> None:
    page.title = "Business Generated Link (BGL)"
    page.window.width = 1000
    page.window.height = 800
    page.window.icon = "icon.png"
    page.theme_mode = ft.ThemeMode.DARK
    page.theme = ft.Theme(color_scheme_seed=ft.Colors.BLUE)
    page.bgcolor = ft.Colors.BLACK
    page.padding = 20

    # --- Controls ---
    enc_key_entry = _bold_field("Encryption Key", password=True, can_reveal_password=True)
    auth_key_entry = _bold_field("Authentication Key", password=True, can_reveal_password=True)
    domain_entry = _bold_field("Domain")
    payload_textbox = ft.TextField(
        label="Payload (JSON)",
        multiline=True,
        min_lines=10,
        max_lines=15,
        value=json.dumps(DEFAULT_PAYLOAD, indent=2),
    )
    link_entry = ft.TextField(label="Resulting Link", read_only=True)

    decrypt_payload_entry = _bold_field("Payload or Link to Decrypt")
    output_textbox = ft.TextField(
        label="Decrypted Payload / Error Message",
        multiline=True,
        min_lines=10,
        max_lines=15,
        read_only=True,
    )

    def show_result(message: str, is_error: bool = False) -> None:
        output_textbox.value = message
        output_textbox.color = ft.Colors.RED if is_error else ft.Colors.WHITE
        page.update()

    def toast(message: str) -> None:
        page.show_dialog(ft.SnackBar(ft.Text(message)))

    # --- Handlers ---
    def on_encrypt(_):
        try:
            link, encrypted = create_link(
                enc_key_entry.value, auth_key_entry.value, domain_entry.value, payload_textbox.value
            )
        except ValidationError as err:
            show_result(str(err), is_error=True)
            return
        except Exception as err:
            show_result(f"Encryption failed: {err}", is_error=True)
            return
        link_entry.value = link
        decrypt_payload_entry.value = encrypted
        show_result("Encryption successful.")

    def on_decrypt(_):
        try:
            pretty = decrypt_payload(
                decrypt_payload_entry.value, enc_key_entry.value, auth_key_entry.value
            )
        except ValidationError as err:
            show_result(str(err), is_error=True)
        except DecryptionError as err:
            show_result(f"Decryption Error: {err}", is_error=True)
        except Exception as err:
            show_result(f"An unexpected error occurred: {err}", is_error=True)
        else:
            show_result(f"Decryption Successful:\n{pretty}")

    def on_clear(_):
        decrypt_payload_entry.value = ""
        output_textbox.value = ""
        page.update()

    async def on_copy(_):
        if link_entry.value:
            await ft.Clipboard().set(link_entry.value)
            toast("Link copied to clipboard!")

    def on_open(_):
        if link_entry.value:
            page.launch_url(link_entry.value)

    # --- Layout ---
    def panel(title: str, controls: list[ft.Control], opacity: float, color) -> ft.Container:
        return ft.Container(
            content=ft.ListView(
                controls=[ft.Text(title, size=24, weight=ft.FontWeight.BOLD, color=ft.Colors.BLUE_200), *controls],
                expand=True,
                spacing=20,
                padding=PANEL_PADDING,
            ),
            padding=20,
            expand=True,
            bgcolor=ft.Colors.with_opacity(opacity, color),
            border_radius=10,
        )

    encrypt_panel = panel(
        "Encryption",
        [
            ft.Button("Encrypt", on_click=on_encrypt, icon=ft.Icons.LOCK),
            enc_key_entry,
            auth_key_entry,
            domain_entry,
            payload_textbox,
            ft.Row(
                [
                    ft.Button("Copy Link", on_click=on_copy, expand=True, icon=ft.Icons.COPY),
                    ft.Button("Open Link", on_click=on_open, expand=True, icon=ft.Icons.OPEN_IN_BROWSER),
                ],
                spacing=10,
            ),
            link_entry,
        ],
        0.1,
        ft.Colors.BLUE_200,
    )
    decrypt_panel = panel(
        "Decryption",
        [
            ft.Button("Decrypt", on_click=on_decrypt, icon=ft.Icons.LOCK_OPEN),
            decrypt_payload_entry,
            ft.Button("Clear", on_click=on_clear, icon=ft.Icons.CLEAR),
            output_textbox,
        ],
        0.05,
        ft.Colors.WHITE,
    )

    page.add(
        ft.Row(
            controls=[encrypt_panel, ft.VerticalDivider(width=1, color=ft.Colors.BLUE_900), decrypt_panel],
            expand=True,
            vertical_alignment=ft.CrossAxisAlignment.START,
        )
    )


def run() -> None:
    ft.run(main)
