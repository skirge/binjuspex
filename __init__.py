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

import tree_sitter_c as tsc
from tree_sitter import Language, Parser, Query
import emoji

from .exporter import ExportCancelled, FunctionExporter
from .rendering import render_pseudo_c_lines

# directory path to the current script
CURRENT_DIR = Path(__file__).parent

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
    def __init__(self, bv: BinaryView, msg: str, destination_path: str):
        """Inits PseudoCDump class"""
        BackgroundTaskThread.__init__(self, msg, can_cancel=True)
        self.bv = bv
        self.destination_path = destination_path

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

        initialize_parser()

        self.destination_path = self.__create_directory()
        self.bv.update_analysis_and_wait()
        functions = list(self.bv.functions)
        exporter = FunctionExporter(
            Path(self.destination_path),
            lambda function: get_pseudo_c(self.bv, function),
            self.__get_function_name,
            lambda: self.cancelled,
        )
        log_info(f'Number of functions to dump: {len(functions)}')
        for count, function in enumerate(functions, start=1):
            if self.cancelled:
                log_warn(
                    f'Pseudo C dump cancelled after {len(exporter)} of '
                    f'{len(functions)} functions')
                return
            function_name = self.__get_function_name(function)
            log_info(f'Dumping function {function_name}')
            self.progress = "Dumping Pseudo C: %d/%d" % (
                count, len(functions))
            try:
                exporter.export(function)
            except ExportCancelled:
                log_warn(
                    f'Pseudo C dump cancelled after {len(exporter)} of '
                    f'{len(functions)} functions')
                return
        log_info(f'Done \nFiles saved in {self.destination_path}')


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

def dump_pseudo_c(bv: BinaryView, function=None) -> None:
    """
    Receives path and instantiates PseudoCDump, and calls PseudoCDump 
    to start the thread in the background.

    Args:
        bv: A Binary Ninja BinaryView instance which is a view on binary data,
            and presents a queryable interface of a binary file.
        function: None.
    """
    destination_path = get_directory_name_input('Destination')

    if destination_path == None:
        log_error(''
                  'No directory was provided to save the decompiled Pseudo C')
        return

    dump = PseudoCDump(bv, 'Starting the Pseudo C Dump...', destination_path)
    dump.start()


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
PluginCommand.register_for_address('Binjuspex\\Pseudo C Dump',
                                   'Dumps Pseudo C for the whole code base',
                                   dump_pseudo_c)
PluginCommand.register_for_function(
    'Binjuspex\\Copy Selected Function Pseudo C',
    'Copies Pseudo C for the selected function to the clipboard',
    copy_function_pseudo_c)
