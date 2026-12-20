import Lake
open Lake DSL

package «tas_dna» where

@[default_target]
lean_lib «TAS_DNA_Transition» where

@[default_target]
lean_lib «TAS_DNA_Concrete» where

@[default_target]
lean_lib «TAS_DNA_WitnessRefinement» where
