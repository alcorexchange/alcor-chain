/*
The EOS VM Optimized Compiler was created in part based on WAVM
https://github.com/WebAssembly/wasm-jit-prototype
subject the following:

Copyright (c) 2016-2019, Andrew Scheidecker
All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
* Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
* Neither the name of WAVM nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL <COPYRIGHT HOLDER> BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#include "LLVMJIT.h"
#include "LLVMEmitIR.h"

#include "llvm/ExecutionEngine/ExecutionEngine.h"
#include "llvm/ExecutionEngine/JITSymbol.h"
#include "llvm/ExecutionEngine/RTDyldMemoryManager.h"
#include "llvm/ExecutionEngine/RuntimeDyld.h"

#include "llvm/Analysis/Passes.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IR/ValueHandle.h"
#include "llvm/IR/DebugLoc.h"
#include "llvm/Object/ObjectFile.h"
#include "llvm/Object/SymbolSize.h"
#include "llvm/Support/Debug.h"
#include "llvm/Support/DataExtractor.h"
#include "llvm/Support/DataTypes.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Target/TargetMachine.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Host.h"
#include "llvm/Support/DynamicLibrary.h"
#include "llvm/IR/DIBuilder.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Transforms/InstCombine/InstCombine.h"
#include "llvm/Transforms/Scalar/InstSimplifyPass.h"
#include "llvm/Transforms/Scalar/JumpThreading.h"
#include "llvm/Transforms/Scalar/SimplifyCFG.h"
#include "llvm/Transforms/Utils/Mem2Reg.h"
#include <memory>
#include <unistd.h>

#include "llvm/Support/LEB128.h"

#define DUMP_UNOPTIMIZED_MODULE 0
#define VERIFY_MODULE 0
#define DUMP_OPTIMIZED_MODULE 0
#define PRINT_DISASSEMBLY 0

#if PRINT_DISASSEMBLY
#include "llvm-c/Disassembler.h"
static void disassembleFunction(U8* bytes,Uptr numBytes)
{
	LLVMDisasmContextRef disasmRef = LLVMCreateDisasm(llvm::sys::getProcessTriple().c_str(),nullptr,0,nullptr,nullptr);

	U8* nextByte = bytes;
	Uptr numBytesRemaining = numBytes;
	while(numBytesRemaining)
	{
		char instructionBuffer[256];
		const Uptr numInstructionBytes = LLVMDisasmInstruction(
			disasmRef,
			nextByte,
			numBytesRemaining,
			reinterpret_cast<Uptr>(nextByte),
			instructionBuffer,
			sizeof(instructionBuffer)
			);
		if(numInstructionBytes == 0 || numInstructionBytes > numBytesRemaining)
			break;
		numBytesRemaining -= numInstructionBytes;
		nextByte += numInstructionBytes;

		printf("\t\t%s\n",instructionBuffer);
	};

	LLVMDisasmDispose(disasmRef);
}
#endif

namespace eosio { namespace chain { namespace eosvmoc {

namespace LLVMJIT
{
	llvm::TargetMachine* targetMachine = nullptr;

	// Allocates memory for the LLVM object loader.
	struct UnitMemoryManager : llvm::RTDyldMemoryManager
	{
		UnitMemoryManager() {}
		virtual ~UnitMemoryManager() override
		{}

		void registerEHFrames(U8* addr, U64 loadAddr,uintptr_t numBytes) override {}
		void deregisterEHFrames() override {}
		
		virtual bool needsToReserveAllocationSpace() override { return true; }
		virtual void reserveAllocationSpace(uintptr_t numCodeBytes,llvm::Align codeAlignment,uintptr_t numReadOnlyBytes,llvm::Align readOnlyAlignment,uintptr_t numReadWriteBytes,llvm::Align readWriteAlignment) override {
			code = std::make_unique<std::vector<uint8_t>>(numCodeBytes + numReadOnlyBytes + numReadWriteBytes);
			ptr = code->data();
		}
		virtual U8* allocateCodeSection(uintptr_t numBytes,U32 alignment,U32 sectionID,llvm::StringRef sectionName) override
		{
			return get_next_code_ptr(numBytes, alignment);
		}
		virtual U8* allocateDataSection(uintptr_t numBytes,U32 alignment,U32 sectionID,llvm::StringRef SectionName,bool isReadOnly) override
		{
			if(SectionName == ".eh_frame") {
				dumpster.resize(numBytes);
				return dumpster.data();
			}
			if(SectionName == ".stack_sizes") {
				return stack_sizes.emplace_back(numBytes).data();
			}
			WAVM_ASSERT_THROW(isReadOnly);

			return get_next_code_ptr(numBytes, alignment);
		}

		virtual bool finalizeMemory(std::string* ErrMsg = nullptr) override {
			code->resize(ptr - code->data());
			return true;
		}

		std::unique_ptr<std::vector<uint8_t>> code;
		uint8_t* ptr;

		std::vector<uint8_t> dumpster;
		std::list<std::vector<uint8_t>> stack_sizes;

		U8* get_next_code_ptr(uintptr_t numBytes, U32 alignment) {
			WAVM_ASSERT_THROW(alignment <= alignof(std::max_align_t));
			uintptr_t p = (uintptr_t)ptr;
			p += alignment - 1LL;
			p &= ~(alignment - 1LL);
			uint8_t* this_section = (uint8_t*)p;
			ptr = this_section + numBytes;
			// sections must fit in what reserveAllocationSpace() was told; the code is copied out of this buffer
			WAVM_ASSERT_THROW(ptr <= code->data() + code->size());

			return this_section;
		}

		UnitMemoryManager(const UnitMemoryManager&) = delete;
		void operator=(const UnitMemoryManager&) = delete;
	};

	// Resolves no symbols at all. The generated code must be self-contained: host functions and intrinsics are
	// reached through the control block at runtime, never through the linker. If LLVM codegen ever references an
	// external symbol (e.g. a memcpy libcall), linking fails instead of baking in an address of this process.
	struct NullResolver : llvm::JITSymbolResolver
	{
		void lookup(const LookupSet& symbols, OnResolvedFunction onResolved) override {
			if(symbols.empty()) {
				onResolved(LookupResult{});
				return;
			}
			std::string names;
			for(const auto& name : symbols) { names += " "; names += name.str(); }
			onResolved(llvm::make_error<llvm::StringError>("EOS VM OC: unresolved external symbols:" + names, llvm::inconvertibleErrorCode()));
		}
		llvm::Expected<LookupSet> getResponsibilitySet(const LookupSet&) override { return LookupSet{}; }
	};

	// The compilation unit for a WebAssembly module: LLVM IR -> object file -> position independent code blob.
	struct JITModule
	{
		void compile(llvm::Module* llvmModule);

		std::shared_ptr<UnitMemoryManager> unitmemorymanager = std::make_shared<UnitMemoryManager>();

		std::map<unsigned, uintptr_t> function_to_offsets;
		std::vector<uint8_t> final_pic_code;
		uintptr_t table_offset = 0;

	private:
		void harvestSymbols(const llvm::object::ObjectFile& objectFile, const llvm::RuntimeDyld::LoadedObjectInfo& loadedObject);
	};

	static Uptr printedModuleId = 0;

	void printModule(const llvm::Module* llvmModule,const char* filename)
	{
		std::error_code errorCode;
		std::string augmentedFilename = std::string(filename) + std::to_string(printedModuleId++) + ".ll";
		llvm::raw_fd_ostream dumpFileStream(augmentedFilename,errorCode,llvm::sys::fs::OF_Text);
		llvmModule->print(dumpFileStream,nullptr);
		///Log::printf(Log::Category::debug,"Dumped LLVM module to: %s\n",augmentedFilename.c_str());
	}

	void JITModule::compile(llvm::Module* llvmModule)
	{
		// Get a target machine object for this host, and set the module to use its data layout.
		llvmModule->setDataLayout(targetMachine->createDataLayout());

		// Verify the module.
		if(DUMP_UNOPTIMIZED_MODULE) { printModule(llvmModule,"llvmDump"); }
		if(VERIFY_MODULE)
		{
			std::string verifyOutputString;
			llvm::raw_string_ostream verifyOutputStream(verifyOutputString);
			if(llvm::verifyModule(*llvmModule,&verifyOutputStream))
			{ Errors::fatalf("LLVM verification errors:\n%s\n",verifyOutputString.c_str()); }
			///Log::printf(Log::Category::debug,"Verified LLVM module\n");
		}

		// The same function pipeline as with LLVM 11 (legacy pass manager), on the new pass manager:
		// mem2reg, instcombine, simplifycfg, jump threading, and InstSimplify in place of the removed
		// ConstantPropagation pass (LLVM 12 release notes name InstSimplify as its replacement).
		// No TargetMachine is given to the PassBuilder, as the legacy pipeline had no target analysis either.
		{
			llvm::LoopAnalysisManager lam;
			llvm::FunctionAnalysisManager fam;
			llvm::CGSCCAnalysisManager cgam;
			llvm::ModuleAnalysisManager mam;
			llvm::PassBuilder passBuilder;
			passBuilder.registerModuleAnalyses(mam);
			passBuilder.registerCGSCCAnalyses(cgam);
			passBuilder.registerFunctionAnalyses(fam);
			passBuilder.registerLoopAnalyses(lam);
			passBuilder.crossRegisterProxies(lam, fam, cgam, mam);

			llvm::FunctionPassManager fpm;
			fpm.addPass(llvm::PromotePass());
			fpm.addPass(llvm::InstCombinePass());
			fpm.addPass(llvm::SimplifyCFGPass());
			fpm.addPass(llvm::JumpThreadingPass());
			fpm.addPass(llvm::InstSimplifyPass());

			llvm::ModulePassManager mpm;
			mpm.addPass(llvm::createModuleToFunctionPassAdaptor(std::move(fpm)));
			mpm.run(*llvmModule, mam);
		}

		if(DUMP_OPTIMIZED_MODULE) { printModule(llvmModule,"llvmOptimizedDump"); }

		// Machine code for the whole module as an ELF object in memory, emitted the way ORC's SimpleCompiler
		// did it with LLVM 11 (addPassesToEmitMC).
		std::unique_ptr<llvm::Module> mod(llvmModule);
		llvm::SmallVector<char, 0> objectBytes;
		{
			llvm::raw_svector_ostream objectStream(objectBytes);
			llvm::legacy::PassManager codegen;
			llvm::MCContext* mcContext;
			if(targetMachine->addPassesToEmitMC(codegen, mcContext, objectStream))
				Errors::fatalf("EOS VM OC: target cannot emit machine code\n");
			codegen.run(*mod);
		}
		auto objectFile = llvm::object::ObjectFile::createObjectFile(llvm::MemoryBufferRef(llvm::StringRef(objectBytes.data(), objectBytes.size()), "eosvmoc"));
		if(!objectFile)
			Errors::fatalf("EOS VM OC: cannot parse the emitted object file: %s\n", llvm::toString(objectFile.takeError()).c_str());

		// Link it into the memory manager's single buffer.
		NullResolver resolver;
		llvm::RuntimeDyld dyld(*unitmemorymanager, resolver);
		dyld.setProcessAllSections(true);
		auto loadedObject = dyld.loadObject(**objectFile);
		if(dyld.hasError())
			Errors::fatalf("EOS VM OC: loading the object failed: %s\n", dyld.getErrorString().str().c_str());
		dyld.resolveRelocations();
		if(dyld.hasError())
			Errors::fatalf("EOS VM OC: linking failed: %s\n", dyld.getErrorString().str().c_str());
		unitmemorymanager->finalizeMemory();

		harvestSymbols(**objectFile, *loadedObject);
		final_pic_code = std::move(*unitmemorymanager->code);
	}

	template<typename T>
	static T expect(llvm::Expected<T> value, const char* what) {
		if(!value)
			Errors::fatalf("EOS VM OC: %s: %s\n", what, llvm::toString(value.takeError()).c_str());
		return std::move(*value);
	}

	// Offsets of the wasm functions and of the table inside the code blob.
	void JITModule::harvestSymbols(const llvm::object::ObjectFile& objectFile, const llvm::RuntimeDyld::LoadedObjectInfo& loadedObject)
	{
		const uintptr_t codeStart = (uintptr_t)unitmemorymanager->code->data();
		for(auto symbolSizePair : llvm::object::computeSymbolSizes(objectFile)) {
			const llvm::object::SymbolRef& symbol = symbolSizePair.first;
			const auto type = expect(symbol.getType(), "symbol type");
			const bool isFunction = type == llvm::object::SymbolRef::ST_Function;
			const bool isData = type == llvm::object::SymbolRef::ST_Data;
			if(!isFunction && !isData)
				continue;
			const llvm::StringRef name = expect(symbol.getName(), "symbol name");
			const uint64_t address = expect(symbol.getAddress(), "symbol address");
			const auto section = expect(symbol.getSection(), "symbol section");
			const uintptr_t loadedAddress = address + (section == objectFile.section_end() ? 0 : loadedObject.getSectionLoadAddress(*section));

			Uptr functionDefIndex;
			if(isFunction && getFunctionIndexFromExternalName(name.str().c_str(),functionDefIndex)) {
				function_to_offsets[functionDefIndex] = loadedAddress - codeStart;
#if PRINT_DISASSEMBLY
				disassembleFunction((U8*)loadedAddress, symbolSizePair.second);
#endif
			} else if(isData && name == getTableSymbolName()) {
				table_offset = loadedAddress - codeStart;
			}
		}
	}

	instantiated_code instantiateModule(const IR::Module& module, uint64_t stack_size_limit, size_t generated_code_size_limit)
	{
		static bool inited;
		if(!inited) {
			inited = true;
			llvm::InitializeNativeTarget();
			llvm::InitializeNativeTargetAsmPrinter();
			llvm::InitializeNativeTargetAsmParser();
			llvm::InitializeNativeTargetDisassembler();
			llvm::sys::DynamicLibrary::LoadLibraryPermanently(nullptr);

			auto targetTriple = llvm::sys::getProcessTriple();

			llvm::TargetOptions to;
			to.EmitStackSizeSection = 1;

			targetMachine = llvm::EngineBuilder().setRelocationModel(llvm::Reloc::PIC_).setCodeModel(llvm::CodeModel::Small).setTargetOptions(to).selectTarget(
				llvm::Triple(targetTriple),"","",llvm::SmallVector<std::string,0>()
				);
		}

		// Emit LLVM IR for the module.
		auto llvmModule = emitModule(module);

		// Construct the JIT compilation pipeline for this module.
		auto jitModule = new JITModule();
		// Compile the module.
		jitModule->compile(llvmModule);

		unsigned num_functions_stack_size_found = 0;
		for(const auto& stacksizes : jitModule->unitmemorymanager->stack_sizes) {
			using de_offset_t = uint64_t;
			llvm::DataExtractor ds(llvm::StringRef(reinterpret_cast<const char*>(stacksizes.data()), stacksizes.size()), true, 8);
			de_offset_t offset = 0;

			while(ds.isValidOffsetForAddress(offset)) {
				ds.getAddress(&offset);
				const de_offset_t offset_before_read = offset;
				const uint64_t stack_size = ds.getULEB128(&offset);
				WAVM_ASSERT_THROW(offset_before_read != offset);

				++num_functions_stack_size_found;
				if(stack_size > stack_size_limit)
					_exit(1);
			}
		}
		if(num_functions_stack_size_found != module.functions.defs.size())
			_exit(1);
		if(jitModule->function_to_offsets.size() != module.functions.defs.size())
			_exit(1);
		if(jitModule->final_pic_code.size() >= generated_code_size_limit)
			_exit(1);

		instantiated_code ret;
		ret.code = jitModule->final_pic_code;
		ret.function_offsets = jitModule->function_to_offsets;
		ret.table_offset = jitModule->table_offset;
		return ret;
	}
}
}}}
