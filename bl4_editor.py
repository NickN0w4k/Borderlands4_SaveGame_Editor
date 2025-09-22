import customtkinter
import tkinter
from tkinter import filedialog, simpledialog
from pathlib import Path
import yaml
import csv
from collections import defaultdict
import zlib
import struct
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from typing import Dict, List, Optional, Union
from dataclasses import dataclass, asdict
import re
import os
import logging

from tkinterdnd2 import DND_FILES, TkinterDnD

# --- YAML Safe Loading ---
def unknown_constructor(loader, _tag_suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    elif isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    else:
        return None
yaml.add_multi_constructor('!', unknown_constructor, yaml.SafeLoader)

# --- Logging Setup ---
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

#region: Crypto and Save/Load Logic
BASE_KEY = bytes((
    0x35, 0xEC, 0x33, 0x77, 0xF3, 0x5D, 0xB0, 0xEA,
    0xBE, 0x6B, 0x83, 0x11, 0x54, 0x03, 0xEB, 0xFB,
    0x27, 0x25, 0x64, 0x2E, 0xD5, 0x49, 0x06, 0x29,
    0x05, 0x78, 0xBD, 0x60, 0xBA, 0x4A, 0xA7, 0x87
))

@dataclass
class ItemStats:
    primary_stat: Optional[int] = None
    secondary_stat: Optional[int] = None
    level: Optional[int] = None
    rarity: Optional[int] = None
    manufacturer: Optional[int] = None
    item_class: Optional[int] = None
    flags: Optional[List[int]] = None

@dataclass
class DecodedItem:
    serial: str
    item_type: str
    item_category: str
    length: int
    stats: ItemStats
    raw_fields: Dict[str, Union[int, List[int]]]
    confidence: str

def derive_key(steamid: str) -> bytes:
    sid = int("".join(ch for ch in steamid if ch.isdigit()), 10)
    sid_le = sid.to_bytes(8, "little", signed=False)
    k = bytearray(BASE_KEY)
    for i in range(8):
        k[i] ^= sid_le[i]
    return bytes(k)

def decrypt_sav_to_yaml(sav_path: Path, steamid: str) -> bytes:
    ciph = sav_path.read_bytes()
    if len(ciph) % 16 != 0:
        raise ValueError(f"Input .sav size {len(ciph)} not multiple of 16")
    key = derive_key(steamid)
    pt_padded = AES.new(key, AES.MODE_ECB).decrypt(ciph)
    try:
        body = unpad(pt_padded, 16, style="pkcs7")
    except ValueError:
        body = pt_padded
    yaml_data = zlib.decompress(body)
    return yaml_data

def encrypt_yaml_to_sav(yaml_data: dict, steamid: str) -> bytes:
    # Ensure no temporary data is left in the file
    if '_DECODED_ITEMS' in yaml_data:
        del yaml_data['_DECODED_ITEMS']
    yaml_bytes = yaml.dump(yaml_data, default_flow_style=False, allow_unicode=True, sort_keys=False).encode('utf-8')
    comp = zlib.compress(yaml_bytes, level=9)
    adler32 = zlib.adler32(yaml_bytes) & 0xffffffff
    uncompressed_length = len(yaml_bytes)
    packed = comp + struct.pack('<I', adler32) + struct.pack('<I', uncompressed_length)
    pt_padded = pad(packed, 16, style="pkcs7")
    key = derive_key(steamid)
    ciph = AES.new(key, AES.MODE_ECB).encrypt(pt_padded)
    return ciph
#endregion

#region: Item Serial Logic
BITPACK_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=!$%&*()[]{}~`^_<>?#;'
BITPACK_CHAR_MAP = {c: i for i, c in enumerate(BITPACK_CHARS)}

def bit_pack_decode(serial: str) -> bytes:
    if serial.startswith('@Ug'):
        payload = serial[3:]
    else:
        payload = serial

    bits = []
    for c in payload:
        if c in BITPACK_CHAR_MAP:
            val = BITPACK_CHAR_MAP[c]
            bits.extend(format(val, '06b'))

    bit_string = ''.join(bits)
    while len(bit_string) % 8 != 0:
        bit_string += '0'

    byte_data = bytearray()
    for i in range(0, len(bit_string), 8):
        byte_val = int(bit_string[i:i+8], 2)
        byte_data.append(byte_val)

    return bytes(byte_data)

def bit_pack_encode(data: bytes, prefix: str = '@Ug') -> str:
    bit_string = ''.join(format(byte, '08b') for byte in data)

    while len(bit_string) % 6 != 0:
        bit_string += '0'

    result = []
    for i in range(0, len(bit_string), 6):
        chunk = bit_string[i:i+6]
        val = int(chunk, 2)
        if val < len(BITPACK_CHARS):
            result.append(BITPACK_CHARS[val])

    return prefix + ''.join(result)

def extract_fields(data: bytes) -> Dict[str, Union[int, List[int]]]:
    fields = {}
    if len(data) >= 4:
        fields['header_le'] = struct.unpack('<I', data[:4])[0]
    if len(data) >= 8:
        fields['field2_le'] = struct.unpack('<I', data[4:8])[0]
    for i in range(min(len(data), 20)):
        fields[f'byte_{i}'] = data[i]
    return fields

def decode_weapon(data: bytes, serial: str) -> DecodedItem:
    fields = extract_fields(data)
    stats = ItemStats(
        primary_stat=struct.unpack('<H', data[0:2])[0] if len(data) >= 2 else None,
        secondary_stat=struct.unpack('<H', data[12:14])[0] if len(data) >= 14 else None,
        manufacturer=fields.get('byte_4'),
        item_class=fields.get('byte_8'),
        rarity=fields.get('byte_1'),
        level=fields.get('byte_13') if fields.get('byte_13') in [2, 34] else None
    )
    return DecodedItem(serial, 'r', 'weapon', len(data), stats, fields, "high" if len(data) in [24, 26] else "medium")

def decode_item_serial(serial: str) -> DecodedItem:
    try:
        data = bit_pack_decode(serial)
        item_type = serial[3] if len(serial) >= 4 and serial.startswith('@Ug') else '?'
        if item_type == 'r': return decode_weapon(data, serial)
        # Other types can be added here later
        return DecodedItem(serial, item_type, 'unknown', len(data), ItemStats(), {}, "low")
    except Exception as e:
        logging.error(f"Failed to decode serial '{serial}': {e}")
        return DecodedItem(serial, 'error', 'decode_failed', 0, ItemStats(), {'error': f"{e}"}, "none")

def encode_item_serial(decoded_item: DecodedItem) -> str:
    try:
        original_data = bit_pack_decode(decoded_item.serial)
        data = bytearray(original_data)
        stats = decoded_item.stats

        if decoded_item.item_type == 'r':
            if stats.primary_stat is not None and len(data) >= 2: struct.pack_into('<H', data, 0, stats.primary_stat)
            if stats.secondary_stat is not None and len(data) >= 14: struct.pack_into('<H', data, 12, stats.secondary_stat)
            if stats.rarity is not None and len(data) >= 2: data[1] = stats.rarity
            if stats.manufacturer is not None and len(data) >= 5: data[4] = stats.manufacturer
            if stats.item_class is not None and len(data) >= 9: data[8] = stats.item_class

        prefix = f'@Ug{decoded_item.item_type}'
        return bit_pack_encode(bytes(data), prefix)
    except Exception as e:
        logging.error(f"Failed to encode item with serial '{decoded_item.serial}': {e}")
        return decoded_item.serial # Return original on failure

def find_and_decode_serials_in_yaml(yaml_data: dict) -> Dict[str, DecodedItem]:
    decoded_serials = {}
    def search(obj, path=""):
        if isinstance(obj, dict):
            for key, value in obj.items():
                new_path = f"{path}.{key}" if path else key
                if isinstance(value, str) and value.startswith('@Ug'):
                    decoded = decode_item_serial(value)
                    if decoded.confidence != "none": decoded_serials[new_path] = decoded
                elif isinstance(value, (dict, list)): search(value, new_path)
        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                new_path = f"{path}[{i}]"
                if isinstance(item, str) and item.startswith('@Ug'):
                    decoded = decode_item_serial(item)
                    if decoded.confidence != "none": decoded_serials[new_path] = decoded
                elif isinstance(item, (dict, list)): search(item, new_path)
    search(yaml_data)
    return decoded_serials

def set_nested_value_by_path(data: dict, path: str, value: str):
    parts = path.replace(']', '').replace('[', '.').split('.')
    current = data
    for part in parts[:-1]:
        if part.isdigit(): current = current[int(part)]
        else: current = current[part]
    final_part = parts[-1]
    if final_part.isdigit(): current[int(final_part)] = value
    else: current[final_part] = value

def extract_and_encode_serials_from_yaml(yaml_data: dict) -> dict:
    if '_DECODED_ITEMS' not in yaml_data: return yaml_data
    result = yaml_data.copy()
    for path, item_info in result['_DECODED_ITEMS'].items():
        stats = ItemStats(**item_info['stats'])
        decoded_item = DecodedItem(serial=item_info['original_serial'], item_type=item_info['item_type'], stats=stats, item_category='', length=0, raw_fields={}, confidence='')
        new_serial = encode_item_serial(decoded_item)
        set_nested_value_by_path(result, path, new_serial)
    del result['_DECODED_ITEMS']
    return result
#endregion

#region: Data Parsing Logic (from save_editor.py)
COSMETIC_CATEGORY_MAP = {
    "Dark Siren": "Unlockable_DarkSiren", "Exo Soldier": "Unlockable_ExoSoldier",
    "Gravitar": "Unlockable_Gravitar", "Paladin": "Unlockable_Paladin",
    "ECHO-4": "Unlockable_Echo4", "Weapons": "Unlockable_Weapons", "Vehicles": "Unlockable_Vehicles"
}

def parse_cosmetics(csv_path):
    cosmetics = defaultdict(list)
    try:
        with open(csv_path, 'r', encoding='utf-8') as f:
            reader = csv.reader(f)
            next(reader) # Skip header
            for row in reader:
                category, _, name = row
                if category in COSMETIC_CATEGORY_MAP:
                    unlock_string = f"{COSMETIC_CATEGORY_MAP[category]}.{name}"
                    cosmetics[category].append(unlock_string)
    except FileNotFoundError:
        logging.warning(f"{csv_path} not found. Cosmetics unlocker will be disabled.")
    return cosmetics

COLLECTIBLE_CATEGORY_MAP = {
    "Sammelobjekte in der Spielwelt - Vault-Symbole": "vaultsymbols", "Sammelobjekte in der Spielwelt - Caches": "caches",
    "Sammelobjekte in der Spielwelt - Shrines": "shrines", "Sammelobjekte in der Spielwelt - Safes": "safes",
    "Sammelobjekte in der Spielwelt - Capsules": "capsules", "Sammelobjekte in der Spielwelt - Evocariums": "evocariums",
    "Sammelobjekte in der Spielwelt - Propa-Speakers": "propaspeakers", "Sammelobjekte in der Spielwelt - Allgemeine ECHO-Logs": "echologs_general",
    "Sammelobjekte in der Spielwelt - Arjay ECHO-Logs": "echologs_arjay", "Sammelobjekte in der Spielwelt - Vault Hunter ECHO-Logs": "echologs_vh"
}

def parse_collectibles(txt_path):
    collectibles = defaultdict(list)
    current_category = None
    try:
        with open(txt_path, 'r', encoding='utf-8-sig') as f:
            for line in f:
                line = line.strip()
                if not line: continue
                if line in COLLECTIBLE_CATEGORY_MAP:
                    current_category = COLLECTIBLE_CATEGORY_MAP[line]
                elif current_category and not line.startswith("Kosmetische"):
                    collectibles[current_category].append(line)
    except FileNotFoundError:
        logging.warning(f"{txt_path} not found. Collectibles unlocker will be disabled.")
    return collectibles
#endregion

# --- Main Application ---
class BL4EditorApp(customtkinter.CTk, TkinterDnD.DnDWrapper):
    def __init__(self, all_cosmetics, all_collectibles):
        super().__init__()
        self.TkdndVersion = TkinterDnD._require(self)

        self.all_cosmetics = all_cosmetics
        self.all_collectibles = all_collectibles
        self.save_data = None
        self.original_sav_path = None
        self.save_type = None
        self.steam_id = ""
        self.decoded_items = {}
        self.weapon_widgets = {}

        self.title("BL4 Save Editor")
        self.geometry("950x750")

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # --- Top Frame ---
        self.top_frame = customtkinter.CTkFrame(self, corner_radius=0)
        self.top_frame.grid(row=0, column=0, sticky="ew", padx=10, pady=10)
        self.top_frame.grid_columnconfigure(1, weight=1)

        self.load_button = customtkinter.CTkButton(self.top_frame, text="Load .sav File", command=self.load_file_dialog)
        self.load_button.grid(row=0, column=0, padx=10, pady=10)
        
        self.save_button = customtkinter.CTkButton(self.top_frame, text="Save to .sav", command=self.save_file, state="disabled")
        self.save_button.grid(row=0, column=2, padx=10, pady=10)

        self.file_label = customtkinter.CTkLabel(self.top_frame, text="Drag & drop a .sav file here or use the load button", text_color="gray", anchor="w")
        self.file_label.grid(row=0, column=1, padx=20, pady=10, sticky="ew")

        # --- Drop Target ---
        self.drop_target = customtkinter.CTkFrame(self, corner_radius=10, border_width=2, border_color="gray50")
        self.drop_target.grid(row=1, column=0, padx=10, pady=(0,10), sticky="nsew")
        self.drop_target.grid_propagate(False)
        self.drop_target.drop_target_register(DND_FILES)
        self.drop_target.dnd_bind('<<Drop>>', self.handle_drop)
        
        self.info_label = customtkinter.CTkLabel(self.drop_target, text="Editor Area: Load a file to begin", font=("", 20))
        self.info_label.place(relx=0.5, rely=0.5, anchor="center")

        self.tab_view = None

    def handle_drop(self, event):
        path_str = event.data.strip('{}')
        if path_str:
            self.process_file(Path(path_str))

    def load_file_dialog(self):
        path = filedialog.askopenfilename(title="Select .sav file", filetypes=(("SAV files", "*.sav"), ("All files", "*.*")))
        if path:
            self.process_file(Path(path))

    def find_steamid_in_path(self, file_path: Path) -> str:
        sep = os.path.sep.replace('\\', '\\\\')
        match = re.search(f'{sep}(7656119[0-9]{{10}}){sep}', str(file_path))
        if match:
            return match.group(1)
        return ""

    def process_file(self, file_path):
        self.original_sav_path = file_path
        steam_id_to_try = self.find_steamid_in_path(file_path) or self.steam_id

        if steam_id_to_try:
            try:
                yaml_bytes = decrypt_sav_to_yaml(self.original_sav_path, steam_id_to_try)
                self.steam_id = steam_id_to_try
                self.save_data = yaml.safe_load(yaml_bytes)
                self.file_label.configure(text=f"Loaded: {self.original_sav_path.name}", text_color="white")
                self.save_button.configure(state="normal")
                self.detect_save_type_and_build_ui()
                return
            except (ValueError, zlib.error) as e:
                # This is likely a wrong SteamID
                logging.warning(f"Decryption failed with guessed SteamID {steam_id_to_try}: {e}")

        self.ask_for_steamid()
        if not self.steam_id:
            self.file_label.configure(text="Operation cancelled: SteamID is required.", text_color="orange")
            return

        try:
            yaml_bytes = decrypt_sav_to_yaml(self.original_sav_path, self.steam_id)
            self.save_data = yaml.safe_load(yaml_bytes)
            self.file_label.configure(text=f"Loaded: {self.original_sav_path.name}", text_color="white")
            self.save_button.configure(state="normal")
            self.detect_save_type_and_build_ui()
        except Exception as e:
            logging.error(f"Decryption failed for {self.original_sav_path.name} with SteamID {self.steam_id}: {e}")
            self.file_label.configure(text=f"Decryption Error. Check SteamID or file.", text_color="red")
            self.save_button.configure(state="disabled")

    def ask_for_steamid(self):
        dialog = customtkinter.CTkInputDialog(text="Enter your 17-digit SteamID:", title="SteamID Required")
        self.steam_id = dialog.get_input()

    def save_file(self):
        if not self.save_data or not self.original_sav_path: return
        
        self.update_data_from_ui()

        if self.save_type == 'character' and self.decoded_items:
            reconstructed = {}
            for path, item in self.decoded_items.items():
                reconstructed[path] = {
                    'original_serial': item.serial,
                    'item_type': item.item_type,
                    'stats': asdict(item.stats)
                }
            self.save_data['_DECODED_ITEMS'] = reconstructed
            self.save_data = extract_and_encode_serials_from_yaml(self.save_data)

        try:
            save_path = filedialog.asksaveasfilename(title="Save .sav file", initialfile=self.original_sav_path.name, defaultextension=".sav", filetypes=(("SAV files", "*.sav"), ("All files", "*.*")))
            if not save_path: return

            sav_bytes = encrypt_yaml_to_sav(self.save_data, self.steam_id)
            Path(save_path).write_bytes(sav_bytes)
            self.file_label.configure(text=f"Saved changes to {Path(save_path).name}", text_color="green")
        except Exception as e:
            logging.error(f"Error saving file: {e}")
            self.file_label.configure(text=f"Error saving file. See logs for details.", text_color="red")

    def detect_save_type_and_build_ui(self):
        if self.tab_view: self.tab_view.destroy()
        
        self.info_label.place_forget()
        self.tab_view = customtkinter.CTkTabview(self.drop_target, anchor="w")
        self.tab_view.pack(expand=True, fill="both", padx=10, pady=10)

        is_character_save = get_nested_value(self.save_data, ['state', 'char_name']) is not None
        is_profile_save = get_nested_value(self.save_data, ['domains', 'local', 'shared']) is not None

        if is_character_save:
            self.save_type = 'character'
            self.decoded_items = find_and_decode_serials_in_yaml(self.save_data)
            self.build_character_ui()
        elif is_profile_save:
            self.save_type = 'profile'
            self.build_profile_ui()
        else:
            self.save_type = 'unknown'
            self.file_label.configure(text="Unknown save file type.", text_color="orange")
            self.tab_view.pack_forget()
            self.info_label.place(relx=0.5, rely=0.5, anchor="center")

    def build_character_ui(self):
        self.tab_view.add("Main Stats")
        self.tab_view.add("Weapons")
        self.tab_view.add("Collectibles")

        stats_tab = self.tab_view.tab("Main Stats")
        stats_tab.grid_columnconfigure(0, weight=1)

        # Group main stats in a frame
        stats_frame = customtkinter.CTkFrame(stats_tab)
        stats_frame.grid(row=0, column=0, padx=20, pady=20, sticky="ew")
        stats_frame.grid_columnconfigure(1, weight=1)

        self.char_name_entry = self._create_entry(stats_frame, "Character Name:", get_nested_value(self.save_data, ['state', 'char_name'], ''), 0)
        self.level_entry = self._create_entry(stats_frame, "Level:", get_nested_value(self.save_data, ['state', 'experience', 0, 'level'], 0), 1)
        self.exp_entry = self._create_entry(stats_frame, "Experience:", get_nested_value(self.save_data, ['state', 'experience', 0, 'points'], 0), 2)
        self.cash_entry = self._create_entry(stats_frame, "Cash:", get_nested_value(self.save_data, ['state', 'currencies', 'cash'], 0), 3)
        self.eridium_entry = self._create_entry(stats_frame, "Eridium:", get_nested_value(self.save_data, ['state', 'currencies', 'eridium'], 0), 4)
        self.skill_points_entry = self._create_entry(stats_frame, "Skill Points:", get_nested_value(self.save_data, ['progression', 'point_pools', 'characterprogresspoints'], 0), 5)
        
        collectibles_tab = self.tab_view.tab("Collectibles")
        customtkinter.CTkButton(collectibles_tab, text="Unlock All World Collectibles", command=self.unlock_all_collectibles).pack(padx=20, pady=20)

        self.build_weapons_ui(self.tab_view.tab("Weapons"))

    def build_weapons_ui(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_columnconfigure(1, weight=2)
        tab.grid_rowconfigure(0, weight=1)

        item_list_frame = customtkinter.CTkScrollableFrame(tab, label_text="Items")
        item_list_frame.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")

        self.weapon_editor_frame = customtkinter.CTkFrame(tab)
        self.weapon_editor_frame.grid(row=0, column=1, padx=10, pady=10, sticky="nsew")

        inventory_items = {k: v for k, v in self.decoded_items.items() if 'inventory' in k or 'slots' in k}

        for item_path, decoded_item in inventory_items.items():
            short_name = item_path.split('.')[-2].replace('_', ' ').title()
            btn_text = f"{decoded_item.item_category.title()}: {short_name}"
            customtkinter.CTkButton(item_list_frame, text=btn_text, command=lambda p=item_path: self.select_weapon_for_editing(p)).pack(fill="x", padx=5, pady=2)

        self.weapon_editor_label = customtkinter.CTkLabel(self.weapon_editor_frame, text="Select an item from the list to edit its stats.", font=("", 14))
        self.weapon_editor_label.pack(pady=20)

    def select_weapon_for_editing(self, item_path):
        for widget in self.weapon_editor_frame.winfo_children(): widget.destroy()

        item = self.decoded_items[item_path]
        self.weapon_widgets = {}

        short_name = item_path.split('.')[-2].replace('_', ' ').title()
        customtkinter.CTkLabel(self.weapon_editor_frame, text=f"Editing: {short_name}", font=("", 16, "bold"), wraplength=350).pack(pady=(10, 5))
        customtkinter.CTkLabel(self.weapon_editor_frame, text=f"({item.item_category.title()})", text_color="gray", wraplength=350).pack(pady=(0, 15))

        stats_scroll_frame = customtkinter.CTkScrollableFrame(self.weapon_editor_frame, label_text="Item Stats")
        stats_scroll_frame.pack(fill="both", expand=True, padx=10, pady=5)
        stats_scroll_frame.grid_columnconfigure(1, weight=1)

        stats_to_edit = asdict(item.stats)
        row_num = 0
        for stat_name, stat_value in stats_to_edit.items():
            if stat_value is not None:
                customtkinter.CTkLabel(stats_scroll_frame, text=f"{stat_name.replace('_', ' ').title()}:").grid(row=row_num, column=0, padx=10, pady=5, sticky="w")
                entry = customtkinter.CTkEntry(stats_scroll_frame)
                entry.grid(row=row_num, column=1, padx=10, pady=5, sticky="ew")
                entry.insert(0, str(stat_value))
                self.weapon_widgets[stat_name] = entry
                row_num += 1
        
        customtkinter.CTkButton(self.weapon_editor_frame, text="Apply Changes to Item", command=lambda p=item_path: self.apply_weapon_stat_changes(p)).pack(pady=15, padx=10)

    def apply_weapon_stat_changes(self, item_path):
        item = self.decoded_items[item_path]
        try:
            for stat_name, entry_widget in self.weapon_widgets.items():
                new_value = int(entry_widget.get())
                setattr(item.stats, stat_name, new_value)
            self.file_label.configure(text=f"Updated stats for {item_path.split('.')[-2]}", text_color="green")
        except (ValueError, TypeError) as e:
            logging.warning(f"Invalid stat input: {e}")
            self.file_label.configure(text=f"Invalid input for stats. Please use numbers.", text_color="orange")

    def build_profile_ui(self):
        self.tab_view.add("Cosmetics")
        cosmetics_tab = self.tab_view.tab("Cosmetics")
        cosmetics_tab.grid_columnconfigure(0, weight=1)

        button_frame = customtkinter.CTkFrame(cosmetics_tab, fg_color="transparent")
        button_frame.pack(pady=20, padx=20, fill="x")
        button_frame.grid_columnconfigure((0, 1), weight=1)
        
        char_map = {"Dark Siren": "Dark Siren", "Exo Soldier": "Exo Soldier", "Gravitar": "Gravitar", "Paladin": "Paladin", "ECHO-4": "ECHO-4", "Weapons": "Weapon Skins", "Vehicles": "Vehicle Skins"}
        row, col = 0, 0
        for char_class in self.all_cosmetics.keys():
            btn_text = f"Unlock All {char_map.get(char_class, char_class)}"
            button = customtkinter.CTkButton(button_frame, text=btn_text, command=lambda c=char_class: self.unlock_cosmetics_for_char(c))
            button.grid(row=row, column=col, padx=5, pady=5, sticky="ew")
            col += 1
            if col > 1:
                col = 0
                row += 1
        
        customtkinter.CTkButton(cosmetics_tab, text="Unlock EVERYTHING", command=self.unlock_all_cosmetics, fg_color="darkred", hover_color="red").pack(pady=(10, 20), padx=20, ipady=10)

    def _create_entry(self, parent, label_text, value, row):
        customtkinter.CTkLabel(parent, text=label_text).grid(row=row, column=0, padx=15, pady=10, sticky="w")
        entry = customtkinter.CTkEntry(parent, width=250)
        entry.grid(row=row, column=1, padx=10, pady=10, sticky="ew")
        entry.insert(0, value)
        return entry

    def update_data_from_ui(self):
        if self.save_type == 'character':
            try:
                set_nested_value(self.save_data, ['state', 'char_name'], self.char_name_entry.get())
                set_nested_value(self.save_data, ['state', 'experience', 0, 'level'], int(self.level_entry.get()))
                set_nested_value(self.save_data, ['state', 'experience', 0, 'points'], int(self.exp_entry.get()))
                set_nested_value(self.save_data, ['state', 'currencies', 'cash'], int(self.cash_entry.get()))
                set_nested_value(self.save_data, ['state', 'currencies', 'eridium'], int(self.eridium_entry.get()))
                set_nested_value(self.save_data, ['progression', 'point_pools', 'characterprogresspoints'], int(self.skill_points_entry.get()))
            except (ValueError, TypeError) as e:
                logging.warning(f"Invalid input in main stats: {e}")
                self.file_label.configure(text=f"Invalid input. Please check your values.", text_color="orange")

    def unlock_cosmetics_for_char(self, char_class):
        if not self.save_data: return
        key_map = {"Dark Siren": "unlockable_darksiren", "Exo Soldier": "unlockable_exosoldier", "Gravitar": "unlockable_gravitar", "Paladin": "unlockable_paladin", "ECHO-4": "unlockable_echo4", "Weapons": "unlockable_weapons", "Vehicles": "unlockable_vehicles"}
        yaml_key = key_map.get(char_class)
        if not yaml_key: return

        unlock_list_path = ['domains', 'local', 'shared', 'unlockables', yaml_key, 'entries']
        unlock_list = get_nested_value(self.save_data, unlock_list_path[:-1], {})
        if 'entries' not in unlock_list:
            unlock_list['entries'] = []
        
        existing_unlocks = set(unlock_list['entries'])
        items_to_add = self.all_cosmetics.get(char_class, [])
        new_unlocks_count = 0
        for item in items_to_add:
            if item not in existing_unlocks:
                unlock_list['entries'].append(item)
                new_unlocks_count += 1
        
        set_nested_value(self.save_data, unlock_list_path, unlock_list['entries'])
        self.file_label.configure(text=f"Unlocked {new_unlocks_count} new items for {char_class}.", text_color="green")

    def unlock_all_cosmetics(self):
        for char_class in self.all_cosmetics.keys():
            self.unlock_cosmetics_for_char(char_class)
        self.file_label.configure(text="Unlocked all cosmetic items.", text_color="green")

    def unlock_all_collectibles(self):
        if not self.save_data: return
        collectibles_dict = get_nested_value(self.save_data, ['stats', 'openworld', 'collectibles'], {})
        new_unlocks_count = 0
        for category, items in self.all_collectibles.items():
            cat_dict = collectibles_dict.setdefault(category, {})
            for item in items:
                if cat_dict.get(item) != 1:
                    cat_dict[item] = 1
                    new_unlocks_count += 1
        set_nested_value(self.save_data, ['stats', 'openworld', 'collectibles'], collectibles_dict)
        self.file_label.configure(text=f"Unlocked {new_unlocks_count} new world collectibles.", text_color="green")

# --- Helper functions for nested data ---
def get_nested_value(data, keys, default=None):
    for key in keys:
        try:
            if isinstance(key, int):
                data = data[key]
            else:
                data = data[key]
        except (KeyError, TypeError, IndexError):
            return default
    return data

def set_nested_value(data, keys, value):
    d = data
    for key in keys[:-1]:
        if isinstance(d, list):
            if isinstance(key, int) and 0 <= key < len(d):
                d = d[key]
            else: return
        else:
            d = d.setdefault(key, {})
    if isinstance(d, list):
        if isinstance(keys[-1], int) and 0 <= keys[-1] < len(d):
            d[keys[-1]] = value
    else:
        d[keys[-1]] = value

if __name__ == "__main__":
    customtkinter.set_appearance_mode("dark")
    customtkinter.set_default_color_theme("blue")

    data_folder = Path(__file__).parent / "data"
    all_cosmetics = parse_cosmetics(data_folder / "all_cosmetics.csv")
    all_collectibles = parse_collectibles(data_folder / "all_collectibles.txt")

    app = BL4EditorApp(all_cosmetics, all_collectibles)
    app.mainloop()