#
# Description:  Binary Ninja plugin to decompile all the codebase in Pseudo C
# and dump it into a given directory, though File -> Export would also work for some
# cases instead of using this plugin, depending on what you are trying to achieve.
#
# Author: Asher Davila (@asher_davila)
# https://github.com/AsherDLL/PCDump-bn
#

import calendar
import ntpath
import os
import time
from pathlib import Path

from binaryninja import *
from binaryninja.enums import TokenEscapingType

import tree_sitter_c as tsc
from tree_sitter import Language, Parser, Query
import emoji
from binaryninja.typeprinter import TypePrinter

from .artifacts import ExportManifest, render_function_header
from .exporter import ExportCancelled, FunctionExporter
from .rendering import render_pseudo_c_lines
from .string_indexer import StringIndexer

# directory path to the current script
CURRENT_DIR = Path(__file__).parent
PLUGIN_VERSION = "1.2"

# query to search tree-sitter's syntax tree for illegal identifier annotations
FUNC_ANNOT_QUERY_STR = """
(function_definition
type: (primitive_type)
declarator: (function_declarator
    declarator: (identifier)
    parameters: (parameter_list)
    . (identifier) @annotation))
"""

parser: Parser
func_annot_query: Query


def initialize_parser() -> None:
    global parser
    global func_annot_query

    c_language = Language(tsc.language())
    parser = Parser(c_language)
    func_annot_query = c_language.query(FUNC_ANNOT_QUERY_STR)


class PseudoCDump(BackgroundTaskThread):
    """PseudoCDump class definition.

    Attributes:
        bv: A Binary Ninja BinaryView instance which is a view on binary data,
            and presents a queryable interface of a binary file.

        msg: A string containing the message displayed when started.
        destination_path: A string containing the path of the folder where
            the Pseudo C code will be dumped.
    """
    def __init__(
        self,
        bv: BinaryView,
        msg: str,
        destination_path: str,
        *,
        export_functions: bool = True,
        export_string_xrefs: bool = False,
    ):
        """Inits PseudoCDump class"""
        BackgroundTaskThread.__init__(self, msg, can_cancel=True)
        self.bv = bv
        self.destination_path = destination_path
        self.export_functions = export_functions
        self.export_string_xrefs = export_string_xrefs

    def __get_function_name(self, function: Function) -> str:
        """Return the analyzed function name without modifying the BinaryView."""
        function_symbol = self.bv.get_symbol_at(function.start)
        if function_symbol is not None and function_symbol.short_name:
            return function_symbol.short_name
        return f'sub_{function.start:x}'

    def __create_directory(self) -> str:
        """This function creates a new directory with a name that is based on
        the name of the file that is being processed and the current time, and
        returns the path of the new directory.
        """
        directory_name = ''.join(
            (f'PseudoCDump_{ntpath.basename(self.bv.file.filename)}_',
             str(calendar.timegm(time.gmtime()))))
        new_directory = os.path.join(self.destination_path, directory_name)
        os.mkdir(new_directory)

        return new_directory

    def run(self) -> None:
        """Method representing the thread's activity. It invokes the callable
        object passed to the object's constructor as the target argument.
        Additionally, writes the content of each function into a <function_name>.c
        file in the provided destination folder.
        """
        global parser
        global func_annot_query

        self.destination_path = self.__create_directory()
        output_directory = Path(self.destination_path)
        manifest = ExportManifest(
            output_directory,
            get_binary_metadata(self.bv),
            PLUGIN_VERSION,
        )
        status = "failed"
        exporter = None
        functions = []
        current_function = None
        current_name = None

        try:
            self.bv.update_analysis_and_wait()
            if self.export_functions:
                initialize_parser()
                all_types_path = output_directory / "all_types.h"
                type_count = write_all_types_header(self.bv, all_types_path)
                manifest.set_all_types(all_types_path, type_count)
                functions = list(self.bv.functions)
                exporter = FunctionExporter(
                    output_directory,
                    lambda function: get_pseudo_c(self.bv, function),
                    self.__get_function_name,
                    lambda: self.cancelled,
                    render_header=lambda function: render_function_header(
                        function.type_tokens),
                )
                log_info(f'Number of functions to dump: {len(functions)}')
                for count, function in enumerate(functions, start=1):
                    if self.cancelled:
                        raise ExportCancelled
                    current_function = function
                    current_name = self.__get_function_name(function)
                    log_info(f'Dumping function {current_name}')
                    self.progress = "Dumping Pseudo C: %d/%d" % (
                        count, len(functions))
                    manifest.add_function(exporter.export(function))

            if self.export_string_xrefs:
                current_function = None
                current_name = None
                string_xrefs_path = output_directory / "string_xrefs.json"
                index = StringIndexer(
                    self.bv,
                    lambda: self.cancelled,
                    self.__update_string_progress,
                ).export(string_xrefs_path)
                manifest.set_string_xrefs(
                    string_xrefs_path,
                    index.string_count,
                    index.xref_count,
                )
            status = "complete"
        except ExportCancelled:
            status = "cancelled"
        except Exception as error:
            manifest.add_error(
                error,
                address=getattr(current_function, "start", None),
                name=current_name,
            )
            log_error(f'Binjuspex export failed: {error}')
        finally:
            try:
                manifest.write(status)
            except Exception as error:
                log_error(f'Could not write export manifest: {error}')

        exported_count = len(exporter) if exporter is not None else 0
        if status == "cancelled":
            if self.export_functions:
                log_warn(
                    f'Binjuspex export cancelled after {exported_count} of '
                    f'{len(functions)} functions')
            else:
                log_warn('Binjuspex string xref export cancelled')
        elif status == "complete":
            log_info(f'Done \nFiles saved in {self.destination_path}')

    def __update_string_progress(self, current: int, total: int) -> None:
        self.progress = f"Indexing string xrefs: {current}/{total}"


def write_all_types_header(bv: BinaryView, destination: Path) -> int:
    """Write all named Binary Ninja types and return their count."""
    types = sorted(bv.types.items(), key=lambda item: str(item[0]))
    if types:
        definitions = TypePrinter.default.print_all_types(
            types,
            bv,
            escaping=TokenEscapingType.NoTokenEscapingType,
        ).rstrip()
        contents = f"#pragma once\n\n{definitions}\n"
    else:
        contents = (
            "#pragma once\n\n"
            "/* No named types were discovered by Binary Ninja. */\n"
        )
    destination.write_text(contents, encoding="utf-8", newline="\n")
    return len(types)


def get_binary_metadata(bv: BinaryView) -> dict[str, object]:
    """Return stable, non-sensitive BinaryView metadata for manifest.json."""
    return {
        "filename": ntpath.basename(bv.file.filename),
        "view_type": getattr(bv, "view_type", None),
        "architecture": getattr(getattr(bv, "arch", None), "name", None),
        "platform": getattr(getattr(bv, "platform", None), "name", None),
        "address_size": getattr(bv, "address_size", None),
    }


def get_pseudo_c(bv: BinaryView, function: Function) -> str:
    """Gets the Pseudo C of the function being dumped. It stores every
    line of the function (header and body) into a list while the function
    is being traversed. Finally, it returns the entire function Pseudo C
    dump.

    Args:
        bv: Binary Ninja view containing the function.
        function: A Binary Ninja Function instance containing
            the current function to be dumped.

    Return:
        lines_of_code: A single string containing the entire Pseudo C code of
            the function.
    """
    settings = DisassemblySettings()
    settings.set_option(DisassemblyOption.ShowAddress, False)
    settings.set_option(DisassemblyOption.WaitForIL, True)
    obj = LinearViewObject.language_representation(bv, settings)
    cursor = LinearViewCursor(obj)
    cursor.seek_to_address(function.highest_address)
    body = bv.get_next_linear_disassembly_lines(cursor)
    cursor.seek_to_address(function.highest_address)
    header = bv.get_previous_linear_disassembly_lines(cursor)

    # Linear View supplies the function declaration omitted by
    # LanguageRepresentationFunction.get_linear_lines(). Pass only the
    # DisassemblyTextLine payloads to the renderer, which removes UI tags.
    lines = (line.contents for line in header + body)
    pseudo_c = emoji.replace_emoji(
        render_pseudo_c_lines(lines), replace="")

    return remove_function_annotations(pseudo_c)
    #return pseudo_c

def remove_function_annotations(src: str) -> str:
    global parser
    global func_annot_query
    """
    Uses tree-sitter to locate invalid function annotations added by Binary
    Ninja. e.g., appending "__noreturn", "__pure" to a function definition.

    Any matches to the query string's like @annotation tags are removed,
    rest is kept the same.
    """
    tree = parser.parse(bytes(src, "utf8"))
    captures = func_annot_query.captures(tree.root_node)
    src_list = list(src)

    if captures:
        for node in captures['annotation']:
            # replace each annotation with the empty string
            for i in range(node.start_byte, node.end_byte):
                src_list[i] = ""

    # reconstruct source code from the list
    return "".join(src_list)

def start_export(
    bv: BinaryView,
    *,
    export_functions: bool,
    export_string_xrefs: bool,
    label: str,
) -> None:
    """Prompt for an output directory and start one background export."""
    destination_path = get_directory_name_input(f'{label} Destination')
    if destination_path is None:
        log_error('No directory was provided for the Binjuspex export')
        return

    task = PseudoCDump(
        bv,
        f'Starting {label}...',
        destination_path,
        export_functions=export_functions,
        export_string_xrefs=export_string_xrefs,
    )
    task.start()


def export_functions(bv: BinaryView) -> None:
    start_export(
        bv,
        export_functions=True,
        export_string_xrefs=False,
        label='Export Functions',
    )


def export_string_xrefs(bv: BinaryView) -> None:
    start_export(
        bv,
        export_functions=False,
        export_string_xrefs=True,
        label='Export String Xrefs',
    )


def export_bundle(bv: BinaryView) -> None:
    start_export(
        bv,
        export_functions=True,
        export_string_xrefs=True,
        label='Export Bundle',
    )


def dump_pseudo_c(bv: BinaryView, function=None) -> None:
    """Backward-compatible entry point for the former Pseudo C Dump command."""
    export_functions(bv)


def copy_function_pseudo_c(bv: BinaryView, function: Function) -> None:
    """Copies the selected function's Pseudo C to the system clipboard."""
    try:
        from PySide6.QtGui import QGuiApplication
    except ImportError:
        log_error('Copying Pseudo C requires the Binary Ninja UI')
        return

    initialize_parser()
    pseudo_c = get_pseudo_c(bv, function)
    QGuiApplication.clipboard().setText(pseudo_c)
    log_info(f'Copied Pseudo C for function at {function.start:#x}')


"""Register the plugin that will be called with an address argument.
"""
PluginCommand.register(
    'Binjuspex\\Export Functions',
    'Exports Pseudo C, function headers, types, and a manifest',
    export_functions,
)
PluginCommand.register(
    'Binjuspex\\Export String Xrefs',
    'Exports discovered strings and their code references',
    export_string_xrefs,
)
PluginCommand.register(
    'Binjuspex\\Export Bundle',
    'Exports functions, types, string references, and a manifest',
    export_bundle,
)
PluginCommand.register_for_function(
    'Binjuspex\\Copy Selected Function Pseudo C',
    'Copies Pseudo C for the selected function to the clipboard',
    copy_function_pseudo_c)
